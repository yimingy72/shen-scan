go -C cmd/web-probe-worker test -p=1 -count=1 -v -run \^TestObscuraModuleGate\$/\(chrome\|obscura\)/dynamic=\(false\|true\)/\(ready\|budget\)\$ 
