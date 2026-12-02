env GOMAXPROCS=2 /tmp/shen-go-toolchain/go/bin/go test -p=1 ./internal/rulelib ./internal/rulesource ./internal/fingerprintbundle ./internal/pocpolicy -count=1 -timeout=120s
