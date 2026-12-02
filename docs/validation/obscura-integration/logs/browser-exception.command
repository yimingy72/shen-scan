go -C cmd/web-probe-worker test -p=1 -count=1 -v -run \^TestBrowserScriptExceptionLifecycle\$/\(chrome\|obscura\)/\(inline\|inline-recovery\)\$ 
