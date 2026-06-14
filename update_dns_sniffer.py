with open('vm/importer/dns_sniffer.py', 'r') as f:
    content = f.read()

import_math = "import math\n"
if 'import math' not in content:
    content = content.replace('import time', 'import time\nimport math')

dga_func = """
def calculate_entropy(data):
    if not data: return 0
    entropy = 0
    for x in set(data):
        p_x = float(data.count(x))/len(data)
        entropy += - p_x*math.log(p_x, 2)
    return entropy

dga_alerts = []
"""
if 'def calculate_entropy' not in content:
    content = content.replace('cache = {}', dga_func + '\ncache = {}')

flush_logic = """
    if dga_alerts:
        alert_rows = []
        for domain, entropy, client_ip in dga_alerts:
            desc = "Possible DGA or DNS Tunneling"
            detail = f"Domain: {domain} | Entropy: {entropy:.2f} | Length: {len(domain)}"
            alert_rows.append((now, "high", client_ip, domain, desc, detail))
        
        try:
            conn.executemany(
                "INSERT INTO security_alerts (timestamp, severity, source, target, description, detail) VALUES (?, ?, ?, ?, ?, ?)",
                alert_rows
            )
            conn.commit()
        except Exception as e:
            print(f"Failed to insert DGA alerts: {e}")
        dga_alerts.clear()
"""
if 'if dga_alerts:' not in content:
    content = content.replace('cache.clear()', flush_logic + '\n    cache.clear()')

dga_check = """
                    # DGA / Tunneling Check
                    if not is_known_good(domain):
                        # Extract the subdomain/base part (remove TLD)
                        parts = domain.split('.')
                        check_str = "".join(parts[:-1]) if len(parts) > 1 else domain
                        ent = calculate_entropy(check_str)
                        # Typical DGA threshold > 4.5, or very long subdomains (>50 chars)
                        if ent > 4.5 or len(check_str) > 50:
                            # We don't have the exact client IP easily from the response packet, 
                            # but we can log the DNS server as source, or "DNS Sniffer"
                            client_ip = packet[IP].dst if IP in packet else "Unknown"
                            dga_alerts.append((domain, ent, client_ip))
                            
"""
if '# DGA / Tunneling Check' not in content:
    content = content.replace('cache[ip] = domain', dga_check + '\n                    cache[ip] = domain')

with open('vm/importer/dns_sniffer.py', 'w') as f:
    f.write(content)
