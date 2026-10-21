package connectivity

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func fixtureUPnPProfile(t *testing.T, serverURL string) Profile {
	t.Helper()
	p := fixtureProfile(UPnP)
	p.Gateway = netip.MustParseAddrPort(strings.TrimPrefix(serverURL, "http://"))
	p.Source.Address = netip.MustParseAddr("127.0.0.1")
	p.Internal = netip.AddrPortFrom(p.Source.Address, 443)
	p.DeviceURL = serverURL + "/device.xml"
	return p
}
func upnpDeviceXML(controlURL string) string {
	return `<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType><friendlyName>fixture</friendlyName><UDN>uuid:fixture</UDN><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn2</serviceId><controlURL>` + controlURL + `</controlURL><SCPDURL>/unused</SCPDURL><eventSubURL>/unused</eventSubURL></service></serviceList></device></root>`
}
func upnpSOAP(action, body string) string {
	return `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:` + action + `Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2">` + body + `</u:` + action + `Response></s:Body></s:Envelope>`
}
func upnpMissing(w http.ResponseWriter) {
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>missing</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
}

func TestUPnPOwnershipReadbackAndTargetedCleanup(t *testing.T) {
	var mu sync.Mutex
	mapped := false
	description := ""
	adds, deletes := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		if r.URL.Path == "/device.xml" {
			_, _ = io.WriteString(w, upnpDeviceXML("/control"))
			return
		}
		action := r.Header.Get("SOAPAction")
		action = strings.TrimSuffix(action, `"`)
		action = action[strings.LastIndex(action, "#")+1:]
		switch action {
		case "GetSpecificPortMappingEntry":
			if !mapped {
				upnpMissing(w)
				return
			}
			_, _ = io.WriteString(w, upnpSOAP(action, fmt.Sprintf("<NewInternalPort>443</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription><NewLeaseDuration>60</NewLeaseDuration>", description)))
		case "GetExternalIPAddress":
			_, _ = io.WriteString(w, upnpSOAP(action, "<NewExternalIPAddress>203.0.113.6</NewExternalIPAddress>"))
		case "AddPortMapping":
			var request struct {
				Body struct {
					Add struct {
						Description string `xml:"NewPortMappingDescription"`
					} `xml:"AddPortMapping"`
				} `xml:"Body"`
			}
			if xml.NewDecoder(r.Body).Decode(&request) != nil {
				w.WriteHeader(400)
				return
			}
			mapped = true
			description = request.Body.Add.Description
			adds++
			_, _ = io.WriteString(w, upnpSOAP(action, ""))
		case "DeletePortMapping":
			mapped = false
			deletes++
			_, _ = io.WriteString(w, upnpSOAP(action, ""))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	request := mappingRequest{Profile: fixtureUPnPProfile(t, server.URL), Lifetime: 60}
	response, sent, err := performUPnP(context.Background(), request, "fixture-owner", false)
	if err != nil || !sent || response.External != netip.MustParseAddrPort("203.0.113.6:8443") {
		t.Fatal(response, sent, err)
	}
	request.External = response.External
	if _, sent, err := performUPnP(context.Background(), request, "different-owner", true); !errors.Is(err, ErrConflict) || sent {
		t.Fatal("another owner mapping was renewed", sent, err)
	}
	request.Lifetime = 0
	if _, sent, err := performUPnP(context.Background(), request, "different-owner", false); !errors.Is(err, ErrConflict) || sent {
		t.Fatal("another owner mapping was deleted", sent, err)
	}
	if _, sent, err := performUPnP(context.Background(), request, "fixture-owner", false); err != nil || !sent {
		t.Fatal(sent, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if adds != 1 || deletes != 1 || mapped {
		t.Fatal("mapping mutations were not targeted", adds, deletes, mapped)
	}
}

func TestUPnPNeverFollowsRedirectOrForeignControlURL(t *testing.T) {
	var foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { foreignHits.Add(1) }))
	defer foreign.Close()
	for _, redirect := range []bool{true, false} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if redirect {
				http.Redirect(w, r, foreign.URL, http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, upnpDeviceXML(foreign.URL+"/control"))
		}))
		p := fixtureUPnPProfile(t, server.URL)
		if client, closeClient, err := upnpClient(context.Background(), p); err == nil {
			closeClient()
			t.Fatal("foreign device/control destination admitted", client)
		}
		server.Close()
	}
	if foreignHits.Load() != 0 {
		t.Fatal("UPnP description escaped its explicit trusted gateway")
	}
}
