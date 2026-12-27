Exercise selective EVE reloads over the command socket while Suricata reads a
continuous PCAP directory. The tests generate FTP and HTTP conversations with
Scapy and adapt existing Suricata-Verify RDP and SSH captures to fresh TCP
tuples. The generated PCAP fixtures use documentation addresses and need no
live interface or capture privileges at test time. Run `generate_traffic.py`
to regenerate them; that step requires Scapy.

The checks cover the command protocol, startup eligibility, priority of
startup overrides, failed opens and rotation recovery, and alert isolation
and rule metadata across state changes. A multi-stage scenario toggles the
FTP, HTTP, RDP and SSH EVE outputs in one process while checking cumulative
counts. The flow and stream cases each enable, disable and re-enable one
output in the same process. Each synthetic flow capture reuses a closed
TCP tuple to produce a flow record before the next reload. The test
disables logging before shutdown to exclude the replacement sessions.

Seeded files distinguish startup truncation from delayed activation,
reopening and reactivation. Duplicate anomaly and drop owners are tested
with enabled and dormant outputs under both startup error policies.

The events captures carry DNS transactions and dropped UDP flows across
reloads. An invalid DNS opcode, a short UDP length and TCP SYN+FIN exercise
application, decoder and stream anomalies. The tests compare IDS with
simulated IPS and check both drop logging modes while a separate EVE
output continues recording alerts. An additional IDS run omits the DNS
logger and checks that DNS transaction anomalies disappear while decoder
and stream anomalies remain.
