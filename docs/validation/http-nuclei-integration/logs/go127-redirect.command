env GOMAXPROCS=2 /var/lib/orca/go1.27.4/bin/go test -p=1 -count=1 ./internal/agent -run \^TestHTTPRedirectUsesFinalRequestAndRemoteIP\$
