"""The disconnect drill: run the stack's own smoke test with the network denied.

See docs/method.md, section 7. ``runner`` sets up the sandbox and runs ``probes`` inside it;
``result`` turns what happened into a drill report and into ledger rows for ``scan --drill``.
"""
