package tor

import "strings"

// StandardConf is the configuration set shown by default.
// Bridge lines, cookie paths, and password material are never included.
var StandardConf = []string{
	"SocksPort",
	"ControlPort",
	"CookieAuthentication",
	"SafeLogging",
	"DisableNetwork",
	"UseBridges",
	"FascistFirewall",
	"ORPort",
	"DirPort",
	"DNSPort",
	"TransPort",
	"ClientUseIPv6",
	"ReachableAddresses",
}

// ConfAllowed reports whether a GETCONF key is safe to return to the operator.
func ConfAllowed(key string) bool {
	if !confKeyRe.MatchString(key) {
		return false
	}
	low := strings.ToLower(key)
	if low == "bridge" || strings.HasPrefix(low, "bridge") {
		return false
	}
	switch low {
	case "hiddenservicedir", "clienttransportplugin", "servertransportplugin":
		return false
	}
	for _, part := range []string{"password", "cookie", "secret", "authenticator"} {
		if strings.Contains(low, part) {
			return false
		}
	}
	return true
}

// InfoAllowed reports whether a GETINFO key is safe and bounded.
// Threats: blocks consensus dumps, bridge digests, and hidden-service
// descriptors. It does not block onions/current, which lists onion
// addresses this control connection created.
func InfoAllowed(key string) bool {
	if !infoKeyRe.MatchString(key) || strings.Contains(key, "..") {
		return false
	}
	low := strings.ToLower(key)
	switch low {
	case "config-text", "ns/all", "desc/all", "md/all", "network-status",
		"dir/status/all", "dir/server/all",
		"dir/status-vote/current/consensus",
		"dir/status-vote/current/consensus-microdesc":
		return false
	}
	if strings.HasPrefix(low, "downloads/bridge") ||
		strings.HasPrefix(low, "hs/client/desc") ||
		strings.HasPrefix(low, "hs/service/desc") {
		return false
	}
	for _, part := range []string{"password", "cookie", "secret"} {
		if strings.Contains(low, part) {
			return false
		}
	}
	return true
}

// EventAllowed is the SETEVENTS set torlook will subscribe to.
func EventAllowed(name string) bool {
	switch strings.ToUpper(name) {
	case "CIRC", "CIRC_MINOR", "STREAM", "ORCONN", "BW",
		"NOTICE", "WARN", "ERR", "ADDRMAP", "GUARD",
		"STATUS_CLIENT", "STATUS_GENERAL", "NETWORK_LIVENESS",
		"HS_DESC", "CONN_BW", "STREAM_BW", "BUILDTIMEOUT_SET":
		return true
	default:
		return false
	}
}

// SignalAllowed is the SIGNAL set torlook will send.
// SHUTDOWN and HALT are not in the set.
func SignalAllowed(name string) bool {
	switch strings.ToUpper(name) {
	case "NEWNYM", "RELOAD", "CLEARDNSCACHE":
		return true
	default:
		return false
	}
}
