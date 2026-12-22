//go:build windows

package probe

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SystemResolvers returns every DNS server of the connected adapters, in
// the order dnsrel tries them (see RankAdapterResolvers). Windows has no
// /etc/resolv.conf; the servers come from GetAdaptersAddresses, the same
// list "ipconfig /all" shows.
func SystemResolvers() ([]Candidate, error) {
	adapters, err := windowsAdapters()
	if err != nil {
		return nil, err
	}
	cs := RankAdapterResolvers(adapters)
	if len(cs) == 0 {
		return nil, errNoResolver
	}
	return cs, nil
}

// SystemGateways returns the IPv4 default gateways of the connected
// adapters, best first (see RankGateways).
func SystemGateways() ([]Gateway, error) {
	adapters, err := windowsAdapters()
	if err != nil {
		return nil, err
	}
	gs := RankGateways(adapters)
	if len(gs) == 0 {
		return nil, errNoGateway
	}
	return gs, nil
}

// scopeID returns the IPv6 scope id (interface index) Windows stored with
// a DNS server address, or 0.
func scopeID(a windows.SocketAddress) uint32 {
	if a.Sockaddr == nil || a.Sockaddr.Addr.Family != windows.AF_INET6 {
		return 0
	}
	return (*syscall.RawSockaddrInet6)(unsafe.Pointer(a.Sockaddr)).Scope_id
}

func windowsAdapters() ([]AdapterDNS, error) {
	size := uint32(15000)
	for tries := 0; tries < 3; tries++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		// 0x80 = GAA_FLAG_INCLUDE_GATEWAYS: also return each adapter's
		// default gateways (for SystemGateways).
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0x80, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []AdapterDNS
		for a := first; a != nil; a = a.Next {
			ad := AdapterDNS{
				Name:        windows.UTF16PtrToString(a.FriendlyName),
				Description: windows.UTF16PtrToString(a.Description),
				Up:          a.OperStatus == windows.IfOperStatusUp,
				Metric:      a.Ipv4Metric,
				Index:       a.Ipv6IfIndex,
				IfIndex:     a.IfIndex,
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip := d.Address.IP(); ip != nil {
					ad.Servers = append(ad.Servers, ip)
					ad.ServerZones = append(ad.ServerZones, scopeID(d.Address))
				}
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				if ip := g.Address.IP(); ip != nil {
					ad.Gateways = append(ad.Gateways, ip)
				}
			}
			out = append(out, ad)
		}
		return out, nil
	}
	return nil, errors.New("GetAdaptersAddresses: buffer kept growing")
}
