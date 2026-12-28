// Package productcatalog defines conservative product identities shared by
// fingerprint observations and the frozen PoC planner. Aliases are explicit;
// substring matches never bind an unrelated product to a vulnerability.
package productcatalog

import (
	"regexp"
	"strconv"
	"strings"
)

type Product struct {
	ID      string `json:"canonical_product_id"`
	Version string `json:"detected_version,omitempty"`
}

var aliases = map[string]string{
	"nginx": "cpe:/a:nginx:nginx", "apache": "cpe:/a:apache:http_server", "apache http server": "cpe:/a:apache:http_server", "httpd": "cpe:/a:apache:http_server",
	"tomcat": "cpe:/a:apache:tomcat", "apache tomcat": "cpe:/a:apache:tomcat",
	"wordpress": "cpe:/a:wordpress:wordpress", "drupal": "cpe:/a:drupal:drupal", "joomla": "cpe:/a:joomla:joomla",
	"grafana": "cpe:/a:grafana:grafana", "jenkins": "cpe:/a:jenkins:jenkins", "gitlab": "cpe:/a:gitlab:gitlab",
	"iis": "cpe:/a:microsoft:internet_information_services", "microsoft iis": "cpe:/a:microsoft:internet_information_services",
	"springboot": "cpe:/a:vmware:spring_boot", "spring boot": "cpe:/a:vmware:spring_boot",
	"nextjs": "cpe:/a:vercel:next.js", "next js": "cpe:/a:vercel:next.js", "next.js": "cpe:/a:vercel:next.js",
	"apache solr": "cpe:/a:apache:solr", "solr": "cpe:/a:apache:solr",
	"jetty": "cpe:/a:eclipse:jetty", "eclipse jetty": "cpe:/a:eclipse:jetty",
	"rabbitmq": "cpe:/a:vmware:rabbitmq", "rabbitmq management": "cpe:/a:vmware:rabbitmq",
	"sharepoint": "cpe:/a:microsoft:sharepoint_server", "microsoft sharepoint": "cpe:/a:microsoft:sharepoint_server",
	"airflow": "cpe:/a:apache:airflow", "apache airflow": "cpe:/a:apache:airflow",
	"flink": "cpe:/a:apache:flink", "apache flink": "cpe:/a:apache:flink",
	"nifi": "cpe:/a:apache:nifi", "apache nifi": "cpe:/a:apache:nifi",
	"hadoop": "cpe:/a:apache:hadoop", "apache hadoop": "cpe:/a:apache:hadoop",
	"aspnet": "cpe:/a:microsoft:asp.net", "asp net": "cpe:/a:microsoft:asp.net", "asp.net": "cpe:/a:microsoft:asp.net",
	"alibaba nacos": "product:nacos", "nacos": "product:nacos",
	"minio": "product:minio",
	"shiro": "product:shiro", "apache shiro": "product:shiro",
	"weblogic": "product:weblogic", "oracle weblogic": "product:weblogic", "weblogic t3": "product:weblogic",
	"struts": "product:struts2", "struts2": "product:struts2", "apache struts": "product:struts2", "apache struts2": "product:struts2",
	"ssh": "product:ssh", "openssh": "cpe:/a:openbsd:openssh", "openbsd openssh": "cpe:/a:openbsd:openssh",
	"dropbear": "cpe:/a:dropbear_ssh_project:dropbear_ssh", "libssh": "cpe:/a:libssh:libssh",
	"redis": "cpe:/a:redis:redis", "redis server": "cpe:/a:redis:redis",
	"mysql": "cpe:/a:oracle:mysql", "oracle mysql": "cpe:/a:oracle:mysql", "mariadb": "cpe:/a:mariadb:mariadb",
	"postgresql": "cpe:/a:postgresql:postgresql", "postgres": "cpe:/a:postgresql:postgresql",
	"memcached": "cpe:/a:memcached:memcached",
	"mongodb": "cpe:/a:mongodb:mongodb", "mongo": "cpe:/a:mongodb:mongodb",
	"ftp": "product:ftp", "vsftpd": "cpe:/a:vsftpd_project:vsftpd", "proftpd": "cpe:/a:proftpd:proftpd",
	"filezilla server": "cpe:/a:filezilla-project:filezilla_server",
	"smtp": "product:smtp", "smtps": "product:smtp", "exim": "cpe:/a:exim:exim", "postfix": "cpe:/a:postfix:postfix",
	"smb": "product:smb", "microsoft ds": "product:smb", "cifs": "product:smb", "samba": "cpe:/a:samba:samba",
	"rdp": "product:rdp", "ms wbt server": "product:rdp", "remote desktop": "product:rdp",
	"vnc": "product:vnc", "rfb": "product:vnc", "realvnc": "product:vnc", "tightvnc": "product:vnc",
	"telnet": "product:telnet",
	"docker": "cpe:/a:docker:docker", "docker engine": "cpe:/a:docker:docker",
	"elasticsearch": "cpe:/a:elastic:elasticsearch", "elastic": "cpe:/a:elastic:elasticsearch",
	"zookeeper": "cpe:/a:apache:zookeeper", "apache zookeeper": "cpe:/a:apache:zookeeper",
	"ldap": "product:ldap", "ldaps": "product:ldap", "openldap": "cpe:/a:openldap:openldap",
	"snmp": "product:snmp",
	"pop3": "product:pop3", "pop3s": "product:pop3",
	"imap": "product:imap", "imaps": "product:imap",
	"ms sql s": "cpe:/a:microsoft:sql_server", "mssql": "cpe:/a:microsoft:sql_server", "microsoft sql server": "cpe:/a:microsoft:sql_server",
	"oracle tns": "cpe:/a:oracle:database_server",
	"kafka": "cpe:/a:apache:kafka", "apache kafka": "cpe:/a:apache:kafka",
	"mqtt": "product:mqtt", "amqp": "product:amqp", "rtsp": "product:rtsp", "rsync": "product:rsync",
	"etcd": "product:etcd", "consul": "product:consul",
}

var numericVersion = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+){0,7})$`)

func ID(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(name, "product:") {
		return name
	}
	if strings.HasPrefix(name, "cpe:2.3:a:") {
		parts := strings.Split(name, ":")
		if len(parts) >= 5 {
			return "cpe:/a:" + parts[3] + ":" + parts[4]
		}
	}
	if strings.HasPrefix(name, "cpe:/a:") {
		parts := strings.Split(name, ":")
		if len(parts) >= 4 {
			return strings.Join(parts[:4], ":")
		}
	}

	name = strings.ToLower(strings.Join(strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(name)), " "))
	if id := aliases[name]; id != "" {
		return id
	}
	if name == "" {
		return ""
	}
	return "product:" + name
}

// Version accepts only unambiguous numeric releases. Vendor suffixes, nightly
// builds and prereleases deliberately fail open in the affected-range filter.
func Version(value string) string {
	m := numericVersion.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return ""
	}
	parts := strings.Split(m[1], ".")
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return ""
		}
		parts[i] = strconv.FormatUint(n, 10)
	}
	return strings.Join(parts, ".")
}

func Resolve(name, version string) Product { return Product{ID: ID(name), Version: Version(version)} }

// Outside returns true only if every well-formed OR range excludes the known
// version. Each comma-separated expression is an AND; unknown syntax never
// removes a template. Empty bounds are not evidence of a safe version.
func Outside(version string, ranges []string) bool {
	version = Version(version)
	if version == "" || len(ranges) == 0 {
		return false
	}
	outside := true
	for _, interval := range ranges {
		inside := true
		var lower, upper string
		var lowerInclusive, upperInclusive bool
		for _, term := range strings.Split(interval, ",") {
			term = strings.TrimSpace(term)
			op := "="
			for _, prefix := range []string{">=", "<=", ">", "<", "="} {
				if strings.HasPrefix(term, prefix) {
					op, term = prefix, strings.TrimSpace(strings.TrimPrefix(term, prefix))
					break
				}
			}
			bound := Version(term)
			if bound == "" {
				return false
			}
			if op == ">" || op == ">=" || op == "=" {
				if lower == "" || compare(bound, lower) > 0 {
					lower, lowerInclusive = bound, op != ">"
				} else if compare(bound, lower) == 0 {
					lowerInclusive = lowerInclusive && op != ">"
				}
			}
			if op == "<" || op == "<=" || op == "=" {
				if upper == "" || compare(bound, upper) < 0 {
					upper, upperInclusive = bound, op != "<"
				} else if compare(bound, upper) == 0 {
					upperInclusive = upperInclusive && op != "<"
				}
			}
			cmp := compare(version, bound)
			inside = inside && (op == "=" && cmp == 0 || op == ">" && cmp > 0 || op == "<" && cmp < 0 || op == ">=" && cmp >= 0 || op == "<=" && cmp <= 0)
		}
		if lower != "" && upper != "" {
			cmp := compare(lower, upper)
			if cmp > 0 || cmp == 0 && (!lowerInclusive || !upperInclusive) {
				return false
			}
		}
		outside = outside && !inside
	}
	return outside
}

func compare(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(x), len(y)); i++ {
		var left, right uint64
		if i < len(x) {
			left, _ = strconv.ParseUint(x[i], 10, 32)
		}
		if i < len(y) {
			right, _ = strconv.ParseUint(y[i], 10, 32)
		}
		if left < right {
			return -1
		}
		if left > right {
			return 1
		}
	}
	return 0
}
