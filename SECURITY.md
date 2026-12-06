# Security policy

## Reporting a vulnerability in brokr

Please use GitHub's private vulnerability reporting on this repository (Security tab, "Report a
vulnerability"). Do not open a public issue for a vulnerability. Expect a first answer within a
week.

## Using brokr

brokr is for brokers you own or have written permission to test. Passive checks connect, subscribe
and read; active checks (`--i-am-authorized`) publish one probe message, send one oversize packet
and briefly take over a session of your second test identity. See the README sections "Safety
rules" and "Threat model of the tool itself".
