package collect

import "testing"

func TestParseLsofFieldOutput(t *testing.T) {
	sample := `p412
cGoogle Chrome
u501
PTCP
n192.168.1.40:54210->104.18.32.7:443
TST=ESTABLISHED
PTCP
n*:8080
TST=LISTEN
PTCP
n[fe80::1]:54321->[2606:4700::1]:443
TST=ESTABLISHED
p900
ccurl
u501
PUDP
n192.168.1.40:51111->1.1.1.1:53
`
	conns := ParseLsofFieldOutput([]byte(sample))
	if len(conns) != 3 {
		t.Fatalf("expected 3 remote connections (skipping LISTEN), got %d: %+v", len(conns), conns)
	}
	if conns[0].PID != 412 || conns[0].Process != "Google Chrome" || conns[0].RemoteIP != "104.18.32.7" || conns[0].RemotePort != 443 {
		t.Fatalf("unexpected conn[0]: %+v", conns[0])
	}
	if conns[1].RemoteIP != "2606:4700::1" || conns[1].RemotePort != 443 {
		t.Fatalf("unexpected IPv6 conn[1]: %+v", conns[1])
	}
	if conns[2].Proto != "udp" || conns[2].RemotePort != 53 {
		t.Fatalf("unexpected UDP conn[2]: %+v", conns[2])
	}
}

func TestParseProcNetTable(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0101A8C0:C100 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 42424 1 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99999 1 0
`
	inodes := map[string]inodeOwner{
		"42424": {pid: 1337, comm: "curl", exe: "/usr/bin/curl"},
	}
	conns := ParseProcNetTable([]byte(tcp), "tcp", false, inodes)
	if len(conns) != 1 {
		t.Fatalf("expected 1 established conn, got %d: %+v", len(conns), conns)
	}
	c := conns[0]
	if c.PID != 1337 || c.Process != "curl" || c.RemoteIP != "8.8.8.8" || c.RemotePort != 443 || c.State != "ESTABLISHED" {
		t.Fatalf("unexpected proc conn: %+v", c)
	}
}

func TestExtractPlistString(t *testing.T) {
	xml := `<plist><dict><key>Label</key><string>com.example.agent</string><key>ProgramArguments</key><array><string>/usr/bin/agent</string></array></dict></plist>`
	if got := extractPlistString(xml, "Label"); got != "com.example.agent" {
		t.Fatalf("got %q", got)
	}
	if got := extractPlistFirstArg(xml); got != "/usr/bin/agent" {
		t.Fatalf("got %q", got)
	}
}
