# infrastructure-blocky-client
Blocky3 client app for ASF Infra

To install on a node, add the following to its yaml:

~~~yaml
pipservice:
  blocky-client:
    tag: master
~~~

## Running locally

The client uses [uv](https://docs.astral.sh/uv/) for dependency management. Dependencies are
declared in `pyproject.toml` and locked in `uv.lock`. From the repository root:

~~~sh
uv run blocky4-client.py
~~~

The client reads `blocky.yaml` from the current directory and manages iptables, so it needs
root to do anything useful.

When changing dependencies, use `uv add` / `uv remove` (or edit `pyproject.toml` and run
`uv lock`) and commit the updated `uv.lock`.
