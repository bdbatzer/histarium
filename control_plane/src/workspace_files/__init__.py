"""Reading sandbox workspaces safely, for the run recorder: walking, bounded diffs of stored versions, commits.

Workspace content is untrusted. ``walk.py`` is the only code that touches it:
no symlink is followed, every read is bounded, special files are skipped. The
host's ``git`` binary is never run; commits are read by dulwich from a
confined copy in a resource-limited subprocess (``gitlog.py``). ``diff.py``
diffs two stored versions within time and size bounds.
"""
