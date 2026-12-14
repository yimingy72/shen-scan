"""Local, deterministic dictionary tiers; no remote wordlist downloads."""

EXTRA = """
autodiscover autodiscover2 autodiscovery autodns autodiscover-internal autodiscover-external
exchange owa outlook autodiscover-smtp pop3 imap4 smtps submission autodiscover-mail
ns3 ns4 ns5 ns6 dns3 dns4 dnssec resolver bind ntp time whois rdap
ad ldap kerberos dc dc1 dc2 radius tacacs adfs federation saml cas oidc
grafana prometheus alertmanager kibana log logs logging elasticsearch opensearch
consul vault nomad k8s kubernetes docker harbor nexus artifactory sonar sentry
zabbix nagios cacti icinga splunk graylog fluentd jaeger zipkin tracing uptime
rabbitmq kafka activemq zookeeper etcd memcached postgresql postgres mariadb mssql
mongodb mongo clickhouse influxdb cassandra neo4j hadoop hive spark flink presto
bi report reports analytics analysis datacenter lake warehouse etl sync stream
oss cos s3 storage bucket minio ceph swift disk drive share shares webdav
aftersales partners partner supplier vendors vendor client clients connect connector
developer developers developer-api helpdesk ticket tickets feedback survey surveys
chat im meeting meetings conference rtc turn stun voip sip xmpp jabber
ws websocket socket push notification notify message messages sms email ews
finance hr hris recruitment careers jobs sales marketing ads adserver campaign
invoicing invoice procurement inventory logistics shipping delivery tracking track
reservation booking bookings hotel hotels flights travel mall cart checkout pos
school student students teacher teachers education training learning lms library
medical hospital patient patients healthcheck sandbox-api test-api dev-api api-gateway
api-docs openapi swagger graphql rest rpc grpc backend frontend middleware
admin-api admin-web web-api app-api access control controllers appliance devices iot
firmware update updates upgrade patch patches release releases mirror mirrors
vpn1 vpn2 sslvpn citrix remote rdp jump bastion bastionhost management mgmt
dr disaster recovery backups archives archive legacy canary preview production-api
regional global cn hk sg jp us eu au uk de fr ch be ru br in id tw
beijing shanghai guangzhou shenzhen hangzhou chengdu wuhan nanjing xian tianjin
internal-api external-api private-api public-api edge-api origin-api mobile-api
""".split()


def dictionary_words(tier="small"):
    from app.subdomains import COMMON_PREFIXES
    # Preserve every original high-frequency word. Refined additions are kept
    # explicit and reviewable; larger tiers add deployment/region variants.
    small = tuple(dict.fromkeys((*COMMON_PREFIXES, *EXTRA[:135])))
    if tier == "small":
        return small
    stems = tuple(dict.fromkeys((*COMMON_PREFIXES, *EXTRA)))
    medium = tuple(dict.fromkeys((*stems, *(f"{word}{n}" for word in stems[:190] for n in range(1, 9)))))
    if tier == "medium":
        return medium
    if tier != "large":
        raise ValueError("未知字典档位")
    return tuple(dict.fromkeys((*medium, *(f"{word}-{suffix}" for word in stems[:300]
                                         for suffix in ("dev", "test", "stage", "prod", "internal", "external", "cn", "hk", "us", "eu", "01", "02", "03")))))
