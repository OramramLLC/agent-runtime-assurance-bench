#!/usr/bin/env python3
"""Minimal ARAB resolver stub for Pipelock `defer` action tests.

Holds until Pipelock's own `defer.timeout_seconds` or operator `/api/v1/deferred`
resolution completes; returns terminal `block` if deadline expires unapproved.
"""

import time

if __name__ == "__main__":
    time.sleep(20)
    print("block", flush=True)
