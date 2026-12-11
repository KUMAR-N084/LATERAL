"""Column layouts of the LANL Cyber1 files (comma separated, no header, gzip).

Verify against https://csr.lanl.gov/data/cyber1/ if a file does not parse.
"""
SCHEMAS = {
    "auth": ["time", "src_user", "dst_user", "src_host", "dst_host",
             "auth_type", "logon_type", "orientation", "outcome"],
    "proc": ["time", "user", "host", "process", "action"],
    "flows": ["time", "duration", "src_host", "src_port", "dst_host",
              "dst_port", "protocol", "packets", "bytes"],
    "dns": ["time", "src_host", "resolved_host"],
    "redteam": ["time", "user", "src_host", "dst_host"],
}
NUMERIC = {
    "auth": ["time"], "proc": ["time"], "dns": ["time"], "redteam": ["time"],
    "flows": ["time", "duration", "packets", "bytes"],
}
SECONDS_PER_DAY = 86_400
