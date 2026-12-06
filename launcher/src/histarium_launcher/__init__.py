"""Histarium host sandbox launcher.

A plain systemd service with no AI model in it and the only Histarium component
holding Docker access. It listens on a Unix socket and accepts exactly six
actions (start, stop, freeze, thaw, kill, status) for sandbox names that have a
project definition; thaw only from the operator container's uid. See ``launcher/AGENTS.md`` for the module map.
"""
