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
counts. Flow and stream outputs each have on, off and on runs with exact
cumulative counts. The flow checks use clean Suricata shutdowns because
offline flow records are emitted when the engine closes and flushes flows.
