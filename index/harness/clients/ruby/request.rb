#!/usr/bin/env ruby
# One HTTPS GET using Ruby's Net::HTTP standard library and the test CA.
require "net/http"
require "uri"

url = URI(ARGV[0] || "https://subject:8443/cdn-cgi/trace")
ca = ENV["PQ_INDEX_CA"] || "/pq-index/tls/tls.crt"

http = Net::HTTP.new(url.host, url.port)
http.use_ssl = true
http.ca_file = ca
http.verify_mode = OpenSSL::SSL::VERIFY_PEER

response = http.get(url.request_uri)
unless response.code == "200" && response.body.match?(/^kex=/)
  warn "unexpected response #{response.code}"
  exit 1
end
$stdout.write(response.body)
