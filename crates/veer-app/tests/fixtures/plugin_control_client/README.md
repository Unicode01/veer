Throwaway TLS material for the plugin HTTP client tests
(src/plugin_control_client/tests.rs): a self-signed "veer test CA" and a
"veer test" server certificate for 127.0.0.1/localhost signed by it, valid
until 2126. The private key protects nothing; it stands in for Go's
httptest test certificate.
