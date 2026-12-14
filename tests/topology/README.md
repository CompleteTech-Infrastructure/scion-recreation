# Fictional topology metadata classification

Run `python3 -m unittest discover -s tests/topology -p 'test_*.py' -v`.

This isolated example classifies an explicitly configured fictional tier and supplied deadline and availability metadata. Missing or unrecognized metadata is unknown; an unlisted tier is not allowed. The example has no clocks, nodes, hostnames, probes, traffic or routing. It does not exercise production code, retries, bulkheads, regional failure isolation or authority protection, and does not complete #72. Real implementation and deployment acceptance remain open.
