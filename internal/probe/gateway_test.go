package probe

import (
	"net"
	"reflect"
	"testing"
)

// The laptop case: Wi-Fi to the home router plus VMware VMnet8 (NAT gateway
// 192.168.80.2) and an IPv6 link-local router. The router's IPv4 address must
// come first; fe80:: gateways are never offered.
func TestRankGatewaysLaptop(t *testing.T) {
	ads := []AdapterDNS{
		{Name: "VMware Network Adapter VMnet8", Description: "VMware Virtual Ethernet Adapter for VMnet8", Up: true, Metric: 10,
			Gateways: []net.IP{net.ParseIP("192.168.80.2")}},
		{Name: "Bluetooth Network Connection", Up: false, Metric: 5, Gateways: []net.IP{net.ParseIP("10.9.9.1")}},
		{Name: "Wi-Fi", Description: "Intel Wi-Fi 6 AX201", Up: true, Metric: 35,
			Gateways: []net.IP{net.ParseIP("fe80::1"), net.ParseIP("192.168.1.1"), net.ParseIP("0.0.0.0")}},
	}
	got := RankGateways(ads)
	want := []Gateway{
		{IP: "192.168.1.1", Adapter: "Wi-Fi"},
		{IP: "192.168.80.2", Adapter: "VMware Network Adapter VMnet8", Note: "virtual adapter, probably not your router"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if gs := RankGateways([]AdapterDNS{{Name: "Wi-Fi", Up: true, Gateways: []net.IP{net.ParseIP("fe80::1")}}}); len(gs) != 0 {
		t.Fatalf("IPv6-only gateway should give none, got %+v", gs)
	}
}

func TestParseProcNetRoute(t *testing.T) {
	table := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n" +
		"tun0\t00000080\t0100000A\t0003\t0\t0\t0\t00000080\t0\t0\t0\n"
	got := ParseProcNetRoute(table)
	want := []Gateway{{IP: "10.0.0.1", Adapter: "eth0"}, {IP: "192.168.1.1", Adapter: "wlan0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}
