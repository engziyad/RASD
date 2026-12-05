# The SIEM pipeline, measured

How long one detection's alert takes, measured many times over, and what a forwarder outage does to it. Each step is a real process on a lab host, and each time is what the lab's Splunk recorded: when the event happened, when it was indexed, and when the scheduled search triggered the alert that holds it. Written by `rasd pipeline --write`.
