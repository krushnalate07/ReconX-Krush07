
from dnslib import RR, QTYPE, RCODE
from dnslib.server import BaseResolver, DNSServer


RECORDS = {
    ("reconx.test.", "A"): "127.0.0.1",
    ("reconx.test.", "AAAA"): "::1",
    ("reconx.test.", "MX"): "10 mail.reconx.test.",
    ("reconx.test.", "NS"): "ns1.reconx.test.",
    ("reconx.test.", "TXT"): '"v=spf1 -all"',
    ("reconx.test.", "SOA"):
        "ns1.reconx.test. admin.reconx.test. "
        "1 3600 600 86400 300",

    ("www.reconx.test.", "CNAME"): "reconx.test.",
    ("1.0.0.127.in-addr.arpa.", "PTR"): "reconx.test.",

    ("api.reconx.test.", "A"): "127.0.0.1",
    ("dev.reconx.test.", "A"): "127.0.0.1",
    ("admin.reconx.test.", "A"): "127.0.0.1",
    ("mail.reconx.test.", "A"): "127.0.0.1",
    ("ns1.reconx.test.", "A"): "127.0.0.1",
    ("staging.reconx.test.", "A"): "127.0.0.1",
    ("blog.reconx.test.", "A"): "127.0.0.1",
    ("portal.reconx.test.", "A"): "127.0.0.1"
}


class LabResolver(BaseResolver):

    def resolve(self, request, handler):

        reply = request.reply()

        name = str(request.q.qname).lower()
        record_type = QTYPE[request.q.qtype]

        value = RECORDS.get((name, record_type))

        if value is not None:

            zone = f"{name} 300 IN {record_type} {value}"

            for record in RR.fromZone(zone):
                reply.add_answer(record)

        elif not any(
            key[0] == name for key in RECORDS
        ):
            reply.header.rcode = RCODE.NXDOMAIN

        reply.header.aa = 1
        reply.header.ra = 0
        reply.header.ad = 0

        return reply


server = DNSServer(
    LabResolver(),
    address="127.0.0.1",
    port=5353
)

print("ReconX DNS Lab Running")
print("DNS Server: 127.0.0.1:5353")
print("Lab Domain: reconx.test")
print("Subdomain Testing Enabled")

server.start()
