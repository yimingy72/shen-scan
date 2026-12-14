// Package servicecatalog describes the built-in go-fastpath-v1 native port
// and protocol probes without importing internal/agent into the control plane.
package servicecatalog

type ProbeSpec struct {
	ID          string `json:"id"`
	Service     string `json:"service"`
	Mode        string `json:"mode"` // active_probe | passive_banner | tls_probe
	DefaultPort string `json:"default_port,omitempty"`
	Description string `json:"description"`
}

// ActiveProbes mirrors serviceProtocolProbes in internal/agent/service_probes_catalog.go
// in exact order; TestServiceCatalogParity verifies 1:1 parity.
func ActiveProbes() []ProbeSpec {
	return []ProbeSpec{
		{ID: "fastpath-msrpc", Service: "msrpc", Mode: "active_probe", DefaultPort: "135, 593, 49152-65535", Description: "DCE/RPC EPM v3.0 Bind"},
		{ID: "fastpath-netbios-ssn", Service: "netbios-ssn", Mode: "active_probe", DefaultPort: "139", Description: "NetBIOS Session Request"},
		{ID: "fastpath-microsoft-ds", Service: "microsoft-ds", Mode: "active_probe", DefaultPort: "445", Description: "SMB Negotiate Protocol"},
		{ID: "fastpath-mysqlx", Service: "mysqlx", Mode: "active_probe", DefaultPort: "33060", Description: "MySQL X Protocol Capability"},
		{ID: "fastpath-mysql", Service: "mysql", Mode: "active_probe", DefaultPort: "3306", Description: "MySQL Ping / Handshake"},
		{ID: "fastpath-redis", Service: "redis", Mode: "active_probe", DefaultPort: "6379", Description: "Redis RESP PING"},
		{ID: "fastpath-memcached", Service: "memcached", Mode: "active_probe", DefaultPort: "11211", Description: "Memcached version command"},
		{ID: "fastpath-postgresql", Service: "postgresql", Mode: "active_probe", DefaultPort: "5432", Description: "PostgreSQL SSLRequest / Startup"},
		{ID: "fastpath-ms-wbt-server", Service: "ms-wbt-server", Mode: "active_probe", DefaultPort: "3389", Description: "RDP X.224 Connection Request"},
		{ID: "fastpath-ldap", Service: "ldap", Mode: "active_probe", DefaultPort: "389", Description: "LDAPv3 Anonymous Bind"},
		{ID: "fastpath-socks5", Service: "socks5", Mode: "active_probe", DefaultPort: "1080", Description: "SOCKS5 Auth Method Greeting"},
		{ID: "fastpath-socks4", Service: "socks4", Mode: "active_probe", DefaultPort: "1080", Description: "SOCKS4 Safe Refusal Probe"},
		{ID: "fastpath-mqtt", Service: "mqtt", Mode: "active_probe", DefaultPort: "1883", Description: "MQTT CONNECT Zero-Client Probe"},
		{ID: "fastpath-amqp", Service: "amqp", Mode: "active_probe", DefaultPort: "5672", Description: "AMQP 0-9-1 Protocol Header"},
		{ID: "fastpath-kafka", Service: "kafka", Mode: "active_probe", DefaultPort: "9092", Description: "Kafka ApiVersions Request"},
		{ID: "fastpath-mongodb", Service: "mongodb", Mode: "active_probe", DefaultPort: "27017", Description: "MongoDB OP_MSG hello"},
		{ID: "fastpath-ms-sql-s", Service: "ms-sql-s", Mode: "active_probe", DefaultPort: "1433", Description: "Microsoft SQL Server TDS Prelogin"},
		{ID: "fastpath-oracle-tns", Service: "oracle-tns", Mode: "active_probe", DefaultPort: "1521", Description: "Oracle TNS Connect Probe"},
		{ID: "fastpath-rtsp", Service: "rtsp", Mode: "active_probe", DefaultPort: "554, 8554", Description: "RTSP/1.0 OPTIONS"},
		{ID: "fastpath-zookeeper", Service: "zookeeper", Mode: "active_probe", DefaultPort: "2181", Description: "ZooKeeper stat Four-Letter Command"},
		{ID: "fastpath-ajp13", Service: "ajp13", Mode: "active_probe", DefaultPort: "8009", Description: "Apache JServ Protocol CPing"},
		{ID: "fastpath-jdwp", Service: "jdwp", Mode: "active_probe", DefaultPort: "8000, 5005", Description: "Java Debug Wire Protocol Handshake"},
		{ID: "fastpath-java-rmi", Service: "java-rmi", Mode: "active_probe", DefaultPort: "1099", Description: "Java RMI JRMI Header"},
		{ID: "fastpath-weblogic-t3", Service: "weblogic-t3", Mode: "active_probe", DefaultPort: "7001, 7002", Description: "Oracle WebLogic T3 Handshake"},
		{ID: "fastpath-rustdesk-1", Service: "rustdesk", Mode: "active_probe", DefaultPort: "21115, 21116", Description: "RustDesk ID/Relay Probe v1"},
		{ID: "fastpath-rustdesk-2", Service: "rustdesk", Mode: "active_probe", DefaultPort: "21115, 21116", Description: "RustDesk Rendezvous Probe v2"},
		{ID: "fastpath-rustdesk-3", Service: "rustdesk", Mode: "active_probe", DefaultPort: "21115, 21116", Description: "RustDesk Rendezvous Probe v3"},
		{ID: "fastpath-rustdesk-4", Service: "rustdesk", Mode: "active_probe", DefaultPort: "21117", Description: "RustDesk Relay Handshake"},
		{ID: "fastpath-http2", Service: "http2", Mode: "active_probe", DefaultPort: "50051, 9090", Description: "HTTP/2 Cleartext Connection Preface"},
		{ID: "fastpath-smtp", Service: "smtp", Mode: "active_probe", DefaultPort: "25, 587", Description: "SMTP EHLO"},
		{ID: "fastpath-imap", Service: "imap", Mode: "active_probe", DefaultPort: "143", Description: "IMAP4 CAPABILITY"},
		{ID: "fastpath-pop3", Service: "pop3", Mode: "active_probe", DefaultPort: "110", Description: "POP3 CAPA"},
	}
}

// PassiveAndTLSProbes lists the protocol banner parsers and TLS/ALPN probes
// built into go-fastpath-v1 alongside the active handshake probes.
func PassiveAndTLSProbes() []ProbeSpec {
	return []ProbeSpec{
		{ID: "fastpath-ssh-banner", Service: "ssh", Mode: "passive_banner", DefaultPort: "22", Description: "SSH-1.99 / SSH-2.0 Greeting Parser"},
		{ID: "fastpath-ftp-banner", Service: "ftp", Mode: "passive_banner", DefaultPort: "21", Description: "FTP 220 Banner Parser"},
		{ID: "fastpath-vnc-banner", Service: "vnc", Mode: "passive_banner", DefaultPort: "5900", Description: "RFB Protocol Version Banner"},
		{ID: "fastpath-telnet-iac", Service: "telnet", Mode: "passive_banner", DefaultPort: "23", Description: "Telnet IAC Option Negotiation"},
		{ID: "fastpath-rsync-banner", Service: "rsync", Mode: "passive_banner", DefaultPort: "873", Description: "@RSYNCD Protocol Greeting"},
		{ID: "fastpath-chargen-banner", Service: "chargen", Mode: "passive_banner", DefaultPort: "19", Description: "Chargen ASCII Sequence Stream"},
		{ID: "fastpath-echo-probe", Service: "echo", Mode: "active_probe", DefaultPort: "7", Description: "Dual-Token TCP Echo Verification"},
		{ID: "fastpath-http-banner", Service: "http", Mode: "passive_banner", DefaultPort: "80, 8080", Description: "HTTP/1.x Response + Structured API Fingerprints"},
		{ID: "fastpath-winrm-http", Service: "winrm", Mode: "passive_banner", DefaultPort: "5985, 5986", Description: "Microsoft-HTTPAPI/2.0 WinRM Listener"},
		{ID: "fastpath-grpc-http", Service: "grpc", Mode: "passive_banner", DefaultPort: "50051", Description: "application/grpc Response Header"},
		{ID: "fastpath-es-http", Service: "elasticsearch", Mode: "passive_banner", DefaultPort: "9200", Description: "Elasticsearch Cluster Metadata"},
		{ID: "fastpath-docker-http", Service: "docker", Mode: "passive_banner", DefaultPort: "2375, 2376", Description: "Docker Engine API Version Header/JSON"},
		{ID: "fastpath-etcd-http", Service: "etcd", Mode: "passive_banner", DefaultPort: "2379", Description: "etcd Cluster Header/Version"},
		{ID: "fastpath-consul-http", Service: "consul", Mode: "passive_banner", DefaultPort: "8500", Description: "Consul HTTP Index Header"},
		{ID: "fastpath-k8s-http", Service: "kubernetes-api", Mode: "passive_banner", DefaultPort: "6443", Description: "Kubernetes API gitVersion JSON"},
		{ID: "fastpath-http-proxy", Service: "http-proxy", Mode: "passive_banner", DefaultPort: "3128, 8080", Description: "HTTP 407 Proxy-Authenticate"},
		{ID: "fastpath-tls-alpn", Service: "https", Mode: "tls_probe", DefaultPort: "443, 8443", Description: "TLS ALPN (h2 / http/1.1) + Tunneled HTTP"},
		{ID: "fastpath-ldaps", Service: "ldaps", Mode: "tls_probe", DefaultPort: "636", Description: "TLS-Wrapped LDAPv3 Bind"},
		{ID: "fastpath-smtps", Service: "smtps", Mode: "tls_probe", DefaultPort: "465", Description: "TLS-Wrapped SMTP EHLO"},
		{ID: "fastpath-imaps", Service: "imaps", Mode: "tls_probe", DefaultPort: "993", Description: "TLS-Wrapped IMAP4 CAPABILITY"},
		{ID: "fastpath-pop3s", Service: "pop3s", Mode: "tls_probe", DefaultPort: "995", Description: "TLS-Wrapped POP3 CAPA"},
	}
}

func AllProbes() []ProbeSpec {
	active := ActiveProbes()
	passive := PassiveAndTLSProbes()
	all := make([]ProbeSpec, 0, len(active)+len(passive))
	all = append(all, active...)
	all = append(all, passive...)
	return all
}
