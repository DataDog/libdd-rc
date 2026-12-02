package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/DataDog/libdd-rc/ffi-hosts/go/rcx509"
)

// debugServicePingURI is the fully-qualified gRPC method name for the
// Remote Config team's example DebugService/Ping RPC.
const debugServicePingURI = "rc.x509.magic_tunnel.remote_config.v1.DebugService/Ping"

func main() {
	url := flag.String("url", "wss://config.datad0g.com/api/v2/ws", "WebSocket URL of the Datadog DC to connect to")
	caFile := flag.String("ca-file", "", "PEM file of CAs to trust for the WebSocket TLS connection, instead of the system roots")
	serverName := flag.String("server-name", "", "TLS server name to verify, if it differs from the URL host (e.g. through a port-forward)")
	dcHostname := flag.String("dc-hostname", "", "hostname that signed messages must be issued for, if it differs from the URL host")
	flag.Parse()

	enableLogging()

	apiKey := os.Getenv("DD_API_KEY")
	if apiKey == "" {
		log.Fatal("DD_API_KEY environment variable must be set")
	}

	// Connect to the Datadog DC, reporting this application as:
	//
	//  Name: testx509-poc
	//  Version: 0.0.1
	//
	opts := []rcx509.Option{rcx509.WithAPIKey(apiKey)}
	if *caFile != "" || *serverName != "" {
		opts = append(opts, rcx509.WithHTTPClient(tlsClient(*caFile, *serverName)))
	}
	if *dcHostname != "" {
		opts = append(opts, rcx509.WithDCHostname(*dcHostname))
	}

	client, err := rcx509.NewClient(*url, "testx509-poc", "0.0.1", opts...)
	if err != nil {
		log.Fatal(err)
	}

	// Register a handler for the DebugService/Ping URI:
	if err := client.RegisterHandler(debugServicePingURI, handlePing); err != nil {
		log.Fatal(err)
	}

	////////////////////////////////////////////////////////////////////////////
	// Looking to start testing your own client code?                         //
	//                                                                        //
	// Feel free to copy this example code to your own application, but don't //
	// PR it into our repo please - your code is yours! :)                    //
	////////////////////////////////////////////////////////////////////////////

	go client.Start()

	fmt.Println("Press Enter to exit...")
	fmt.Scanln()

	client.Close()
}

// tlsClient returns an HTTP client that trusts the CAs in caFile (or the system
// roots if empty) and verifies serverName (or the URL host if empty).
func tlsClient(caFile, serverName string) *http.Client {
	config := &tls.Config{ServerName: serverName}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			log.Fatal(err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			log.Fatalf("no certificates in %s", caFile)
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	return &http.Client{Transport: transport}
}

func enableLogging() {
	const ENV = "RC_LOG"

	// Set the log level to "debug" if nothing was specified (library defaults
	// to "info").
	if _, ok := os.LookupEnv(ENV); !ok {
		os.Setenv(ENV, "debug")
	}

	// Emit the client library's own tracing output on stderr.
	if err := rcx509.EnableLogSink(os.Stderr); err != nil {
		log.Fatal(err)
	}
}
