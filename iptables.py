#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Blocky4 async iptables handling module"""

import asyncio
import sys
import re
import netaddr
import typing
import shutil

MAX_IPTABLES_TRIES = 10  # If we can't get iptables to unlock after 10 retries, it's hosed. Give up
ENV_EXEC = "/usr/bin/env"
IPTABLES_EXEC = shutil.which("iptables")
IP6TABLES_EXEC = shutil.which("ip6tables")
IPSET_EXEC = shutil.which("ipset")

# Bans live in one ipset per IP version, matched by a single DROP rule per version at the top of INPUT.
# Keeping thousands of bans out of iptables keeps them out of Puppet's way: the puppetlabs-firewall module
# misnames unmanaged rules once a host has ~1000 of them and then rewrites the wrong line.
SETS = {4: "blocky4", 6: "blocky6"}
# The comment must be unique across IPv4 and IPv6 (Puppet checks names across both), and must sort before
# every Puppet rule name ("000 ...") so Puppet's idea of rule order matches the rule really being first.
RULE_COMMENTS = {4: "0 blocky ipv4", 6: "0 blocky ipv6"}
MAX_SET_SIZE = 1048576
# A ban left in INPUT by Blocky/3 or earlier Blocky/4, as printed by iptables -S
LEGACY_BAN = re.compile(r'^-A INPUT -s (\S+) -m comment --comment (?:"(.*)"|(\S+)) -j DROP$')
# Puppet names rules "<number> <text>"; never touch those
PUPPET_NAME = re.compile(r"^\d+[ \t-]")


class Entry:
    """An iptables entry in a chain"""

    def __init__(self, chain, line_number, action, protocol, option, source, destination, extensions):
        self.chain = chain
        self.line_number = line_number
        self.action = action
        self.protocol = protocol
        self.option = option
        self.source = source
        self.as_net = netaddr.IPNetwork(source)
        self.destination = destination
        self.extensions = extensions

    def __repr__(self):
        return str(self.as_net)

    def __hash__(self):
        return self.as_net

    def __eq__(self, other):
        if isinstance(other, Entry):
            return self.as_net == other.as_net
        if isinstance(other, netaddr.IPNetwork):
            return self.as_net == other
        if isinstance(other, str):
            return self.source == other or str(self.as_net) == other
        return False

    def to_dict(self):
        return {
            "chain": self.chain,
            "line_number": self.line_number,
            "action": self.action,
            "protocol": self.protocol,
            "option": self.option,
            "source": self.source,
            "destination": self.destination,
            "extensions": self.extensions,
        }


class Chain:
    """An iptables chain with a name and a set of rules"""

    def __init__(self, chain="INPUT"):
        self.chain = chain
        self.items = []

    async def refresh(self):
        """Gets a list of all bans in a chain, according to iptables"""
        chain_list = []

        # Get IPv4 list
        for i in range(0, MAX_IPTABLES_TRIES):
            out = None
            try:
                proc = await asyncio.subprocess.create_subprocess_exec(
                    ENV_EXEC,
                    IPTABLES_EXEC,
                    "--list",
                    self.chain,
                    "-n",
                    "--line-numbers",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await proc.communicate()
                assert proc.returncode == 0, stderr
                out = stdout
            except AssertionError as err:
                if "you must be root" in str(err) or "Permission denied" in str(err):
                    print(
                        "Looks like blocky doesn't have permission to access iptables, giving up completely! (are you "
                        "running as root?)"
                    )
                    sys.exit(-1)
                if "No chain/target/match" in str(err):
                    continue
                await asyncio.sleep(1)  # write lock, probably
            if out:
                for line in out.decode("ascii").split("\n"):
                    m = re.match(
                        r"^(\d+)\s+([-0-9a-zA-Z]+)\s+(all|tcp|udp|\d)\s+(\S+)\s+([0-9a-f.:/]+)\s+([0-9a-f.:/]+)\s*(.*?)$", line
                    )
                    if m:
                        line_number = m.group(1)
                        action = m.group(2)
                        protocol = m.group(3)
                        option = m.group(4)
                        source = m.group(5)
                        destination = m.group(6)
                        extensions = m.group(7)
                        if action and action not in ["DROP", "REJECT"]:   # We only want drops and rejects
                            continue
                        # Any-source rules are host firewall policy, never a Blocky ban. Matching them
                        # would make every allow delete the host's default drop/reject rules.
                        if source in ("0.0.0.0/0", "::/0"):
                            continue
                        entry = Entry(
                            self.chain, line_number, action, protocol, option, source, destination, extensions
                        )

                        chain_list.append(entry)
                break
        # Get IPv6 list
        if IP6TABLES_EXEC:
            for i in range(0, MAX_IPTABLES_TRIES):
                try:
                    proc = await asyncio.subprocess.create_subprocess_exec(
                        ENV_EXEC,
                        IP6TABLES_EXEC,
                        "--list",
                        self.chain,
                        "-n",
                        "--line-numbers",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, stderr = await proc.communicate()
                    assert proc.returncode == 0, stderr
                    out = stdout
                except AssertionError as err:
                    if "you must be root" in str(err):
                        print(
                            "Looks like blocky doesn't have permission to access ip6tables, giving up completely! (are you "
                            "running as root?)"
                        )
                        sys.exit(-1)
                    if "No chain/target/match" in str(err):
                        continue
                    await asyncio.sleep(1)  # write lock, probably
                if out:
                    for line in out.decode("ascii").split("\n"):
                        # Unlike ipv4 iptables, the 'option' thing is blank here, so omit it
                        m = re.match(r"^(\d+)\s+([-0-9a-zA-Z]+)\s+(all|tcp|udp)\s+([0-9a-f.:/]+)\s+([0-9a-f.:/]+)\s*(.*?)$", line)
                        if m:
                            line_number = m.group(1)
                            action = m.group(2)
                            protocol = m.group(3)
                            source = m.group(4)
                            destination = m.group(5)
                            extensions = m.group(6)
                            if action and action not in ["DROP", "REJECT"]:   # We only want drops and rejects
                                continue
                            # Any-source rules are host firewall policy, never a Blocky ban. Matching them
                            # would make every allow delete the host's default drop/reject rules.
                            if source in ("0.0.0.0/0", "::/0"):
                                continue
                            entry = Entry(
                                self.chain, line_number, action, protocol, None, source, destination, extensions
                            )

                            chain_list.append(entry)
                    break
        self.items = chain_list

    async def add(self, ip, reason="No reason given"):
        """Bans an IP or CIDR block generically"""
        rv = await iptables(self, ip, "-A", message=reason)
        if rv:
            return True
        return False

    async def remove(self, ip):
        """Unbans an IP or net block"""
        entry = self.is_blocked(ip)
        if entry:
            print(f"Removing entry {entry.source} from line {entry.line_number} in {self.chain}")
            await self.unban_line(entry.line_number, protocol=entry.as_net.version)
            await self.refresh()  # Line numbers will now have changed, refresh the chain
            return True
        return False

    async def unban_line(self, linenumber, protocol=4):
        """Unbans an IP or block by line number"""
        if not linenumber:
            return
        exe = IPTABLES_EXEC
        if protocol == 6:
            exe = IP6TABLES_EXEC
        try:
            proc = await asyncio.subprocess.create_subprocess_exec(
                ENV_EXEC,
                exe,
                "-D",
                self.chain,
                linenumber,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()
            assert proc.returncode == 0, stderr
        except AssertionError as err:  # iptables error, expected result variant
            return False
        return True

    def is_blocked(self, ip: typing.Union[Entry, str, netaddr.IPNetwork]) -> typing.Optional[Entry]:
        """Finds out if an IP address or block is contained within a block in this chain. Returns the matching block
        rule if any"""
        if isinstance(ip, Entry):
            if ip in self.items:
                return ip
            return
        if isinstance(ip, str):
            ip = netaddr.IPNetwork(ip)
        for entry in self.items:
            # Either the block is contained within a rule, or the rule is contained within the block...who knows!
            if ip in entry.as_net or entry.as_net in ip:
                return entry


async def iptables(chain, ip, action, message="Blocked by Blocky/4"):
    """Runs an iptables action on an IP (-A, -C or -D), returns true if
    succeeded, false otherwise"""
    try:
        exe = IPTABLES_EXEC
        if ":" in ip:
            exe = IP6TABLES_EXEC
        proc = await asyncio.subprocess.create_subprocess_exec(
            ENV_EXEC,
            exe,
            action,
            chain.chain,
            "-s",
            ip,
            "-j",
            "DROP",
            "-m",
            "comment",
            "--comment",
            message,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        assert proc.returncode == 0, "Could not run iptables!!: %s" % stderr
    except AssertionError as err:  # iptables error, expected result variant
        print(err)
        return False
    return True

async def run(*args):
    """Runs a command, returns (returncode, stdout, stderr)"""
    proc = await asyncio.subprocess.create_subprocess_exec(
        ENV_EXEC, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    return proc.returncode, stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")


class IPSet(Chain):
    """Blocky's own bans, kept in the blocky4/blocky6 ipsets"""

    def __init__(self):
        super().__init__("blocky")
        self.execs = {4: IPTABLES_EXEC, 6: IP6TABLES_EXEC}

    async def setup(self):
        """Creates the sets and their INPUT rules, then moves any old per-rule bans out of INPUT"""
        if not IPSET_EXEC:
            print("ipset not found, Blocky cannot ban anything! (is the ipset package installed?)")
            sys.exit(-1)
        for version, name in SETS.items():
            family = "inet" if version == 4 else "inet6"
            rc, _, err = await run(
                IPSET_EXEC, "create", name, "hash:net", "family", family, "comment", "maxelem", str(MAX_SET_SIZE), "-exist"
            )
            if rc != 0:
                print(f"Could not create ipset {name}: {err.strip()}")
                sys.exit(-1)
        await self.ensure_rules()
        await self.migrate()
        await self.refresh()

    async def ensure_rules(self):
        """Makes sure INPUT drops traffic from the sets. Inserted at the top, so a ban beats every accept rule"""
        for version, exe in self.execs.items():
            if not exe:
                continue
            spec = ["-m", "set", "--match-set", SETS[version], "src", "-m", "comment", "--comment", RULE_COMMENTS[version], "-j", "DROP"]
            rc, _, _ = await run(exe, "-w", "-C", "INPUT", *spec)
            if rc != 0:
                rc, _, err = await run(exe, "-w", "-I", "INPUT", "1", *spec)
                if rc == 0:
                    print(f"Added '{RULE_COMMENTS[version]}' rule to the top of INPUT")
                else:
                    print(f"Could not add '{RULE_COMMENTS[version]}' rule to INPUT: {err.strip()}")

    async def migrate(self):
        """Moves bans that older Blocky versions added as INPUT rules into the sets.
        The new entry goes in before the old rule is deleted, so the ban never lapses."""
        for version, exe in self.execs.items():
            if not exe:
                continue
            rc, out, err = await run(exe, "-w", "-S", "INPUT")
            if rc != 0:
                print(f"Could not list INPUT: {err.strip()}")
                continue
            moved = 0
            for line in out.splitlines():
                m = LEGACY_BAN.match(line)
                if not m:
                    continue
                source = m.group(1)
                comment = m.group(2).replace('\\"', '"') if m.group(2) is not None else m.group(3)
                if PUPPET_NAME.match(comment) or netaddr.IPNetwork(source).prefixlen == 0:
                    continue
                if not await self._ipset("add", source, comment):
                    continue
                rc, _, err = await run(exe, "-w", "-D", "INPUT", "-s", source, "-m", "comment", "--comment", comment, "-j", "DROP")
                if rc == 0:
                    moved += 1
                else:
                    print(f"Could not remove old INPUT ban for {source}: {err.strip()}")
            if moved:
                print(f"Moved {moved} IPv{version} bans from INPUT rules to ipset {SETS[version]}")

    async def refresh(self):
        """Gets the list of bans in both sets"""
        items = []
        for version, name in SETS.items():
            rc, out, err = await run(IPSET_EXEC, "save", name)
            if rc != 0:
                print(f"Could not list ipset {name}: {err.strip()}")
                continue
            items += parse_ipset_save(out, name, version, len(items))
        self.items = items

    async def add(self, ip, reason="No reason given"):
        """Bans an IP or CIDR block"""
        return await self._ipset("add", ip, reason)

    async def remove(self, ip):
        """Unbans an IP or net block"""
        entry = self.is_blocked(ip)
        if not entry:
            return False
        print(f"Removing entry {entry.source} from ipset {entry.chain}")
        rv = await self._ipset("del", entry.source)
        await self.refresh()
        return rv

    async def _ipset(self, action, ip, comment=None):
        net = netaddr.IPNetwork(ip)
        args = [IPSET_EXEC, action, SETS[net.version], str(net.cidr), "-exist"]
        if comment is not None:
            # ipset refuses '"' in comments and caps them at 255 bytes
            comment = comment.replace('"', "'")
            args += ["comment", comment.encode("utf-8")[:255].decode("utf-8", "ignore")]
        rc, _, err = await run(*args)
        if rc != 0:
            print(f"ipset {action} {net.cidr} failed: {err.strip()}")
        return rc == 0


def parse_ipset_save(out, name, version, offset=0):
    """Turns 'ipset save' output into Entry objects, so uploads keep the same shape as iptables rules"""
    entries = []
    anywhere = "0.0.0.0/0" if version == 4 else "::/0"
    for line in out.splitlines():
        m = re.match(r'^add \S+ (\S+)(?: comment "(.*)")?$', line)
        if m:
            entries.append(
                Entry(name, str(offset + len(entries) + 1), "DROP", "all", "--", m.group(1), anywhere, f"/* {m.group(2) or ''} */")
            )
    return entries


# Tests go below:


async def test():
    """Test! fetch all entries in INPUT chain and print them"""
    my_chain = Chain("INPUT")
    await my_chain.refresh()
    for entry in my_chain.items:
        print(entry)


if __name__ == "__main__":
    loop = asyncio.get_event_loop()
    loop.run_until_complete(test())
