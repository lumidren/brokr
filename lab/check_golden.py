#!/usr/bin/env python3
"""Compare lab results with lab/golden/*.json and write a summary.

Rules:
* every broker's scan must report exactly the golden finding ids;
* hardened brokers must have no finding of severity high or critical;
