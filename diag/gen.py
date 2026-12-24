import json,sys
# args: socks_port dns_port test_app_regex out
sp,dp,rx,out=int(sys.argv[1]),int(sys.argv[2]),sys.argv[3],sys.argv[4]
def socks(tag,user): return {"type":"socks","tag":tag,"server":"127.0.0.1","server_port":sp,"version":"5","username":user,"password":"x","bind_interface":"lo0" if len(sys.argv)<6 else "lo"}
c={"log":{"level":"debug","timestamp":True},
"dns":{"servers":[
 {"type":"fakeip","tag":"dns-fake","inet4_range":"198.19.0.0/18"},
 {"type":"https","tag":"dns-direct","server":"9.9.9.9","tls":{"enabled":True,"server_name":"dns.quad9.net"}},
 {"type":"https","tag":"dns-tor","server":"9.9.9.9","tls":{"enabled":True,"server_name":"dns.quad9.net"},"detour":"tor-rest"}],
 "rules":[{"query_type":["A","AAAA","HTTPS","SVCB"],"action":"route","server":"dns-fake","rewrite_ttl":1}],
 "final":"dns-tor"},
"inbounds":[
 {"type":"tun","tag":"tun-in","address":["198.18.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":True,"strict_route":True},
 {"type":"direct","tag":"dns-in","listen":"127.0.0.1","listen_port":dp}],
"outbounds":[socks("tor-0","app-0"),socks("tor-rest","rest"),{"type":"direct","tag":"direct"}],
"route":{"rules":[
 {"inbound":"dns-in","action":"hijack-dns"},
 {"port":53,"action":"hijack-dns"},
 {"process_path_regex":[rx],"network":"udp","action":"reject"},
 {"process_path_regex":[rx],"action":"route","outbound":"tor-0"},
 {"domain_suffix":["onion"],"action":"reject"},
 {"process_path_regex":["."],"action":"route","outbound":"direct"},
 {"network":"udp","action":"reject"}],
 "final":"tor-rest","auto_detect_interface":True,
 "default_domain_resolver":{"server":"dns-direct","strategy":"prefer_ipv4"}}}
json.dump(c,open(out,"w"),indent=1)
