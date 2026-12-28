package productcatalog

import "testing"

func TestCanonicalProductExactAliases(t *testing.T) {
	for _, pair := range [][2]string{{"tomcat", "Apache Tomcat"}, {"Apache", "httpd"}, {"Next_js", "Next.js"}, {"IIS", "Microsoft-IIS"}, {"cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*", "Apache Tomcat"}} {
		if ID(pair[0]) != ID(pair[1]) {
			t.Fatalf("aliases differ: %v", pair)
		}
	}
	if ID("nginxplus") == ID("nginx") || ID("Acme Portal") == ID("Acme") {
		t.Fatal("substring product collision")
	}
	if ID(ID("Acme")) != ID("Acme") {
		t.Fatal("identity is not idempotent")
	}
}

func TestAffectedVersionBoundariesAndUnknowns(t *testing.T) {
	for _, tc := range []struct {
		version string
		ranges  []string
		outside bool
	}{
		{"1.2.0", []string{">=1.0, <1.2"}, true},
		{"1.1.9", []string{">=1.0, <1.2"}, false},
		{"v01.02", []string{"=1.2.0"}, false},
		{"2.4", []string{"<1.2", ">=2.0, <=2.4"}, false},
		{"2.5", []string{"<1.2", ">=2.0, <=2.4"}, true},
		{"2.0-beta", []string{"<1.2"}, false},
		{"", []string{"<1.2"}, false},
		{"2.0", nil, false},
		{"2.0", []string{"<1.2", "bad metadata"}, false},
		{"2.0", []string{">=3, <2"}, false},
		{"2.0", []string{">2, <=2"}, false},
		{"2.0", []string{""}, false},
		{"2.0", []string{"~1.2"}, false},
		{"2.0", []string{"<4294967296"}, false},
	} {
		if got := Outside(tc.version, tc.ranges); got != tc.outside {
			t.Errorf("Outside(%q,%v)=%v", tc.version, tc.ranges, got)
		}
	}
}

func TestPortServiceProductAliases(t *testing.T) {
	cases := []struct {
		alias string
		want  string
	}{
		{"OpenSSH", "cpe:/a:openbsd:openssh"},
		{"ssh", "product:ssh"},
		{"Redis", "cpe:/a:redis:redis"},
		{"MariaDB", "cpe:/a:mariadb:mariadb"},
		{"postgres", "cpe:/a:postgresql:postgresql"},
		{"PostgreSQL", "cpe:/a:postgresql:postgresql"},
		{"memcached", "cpe:/a:memcached:memcached"},
		{"MongoDB", "cpe:/a:mongodb:mongodb"},
		{"vsftpd", "cpe:/a:vsftpd_project:vsftpd"},
		{"samba", "cpe:/a:samba:samba"},
		{"ms-wbt-server", "product:rdp"},
		{"RealVNC", "product:vnc"},
		{"Elasticsearch", "cpe:/a:elastic:elasticsearch"},
		{"ZooKeeper", "cpe:/a:apache:zookeeper"},
		{"OpenLDAP", "cpe:/a:openldap:openldap"},
	}
	for _, tc := range cases {
		if got := ID(tc.alias); got != tc.want {
			t.Errorf("ID(%q) = %q, want %q", tc.alias, got, tc.want)
		}
	}
}
