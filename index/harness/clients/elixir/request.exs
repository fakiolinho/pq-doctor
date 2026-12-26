# One HTTPS GET using Elixir's httpc/ssl standard library and the test CA.
url = List.first(System.argv()) || "https://subject:8443/cdn-cgi/trace"
ca = System.get_env("PQ_INDEX_CA") || "/harness/tls/tls.crt"

:inets.start()
:ssl.start()
http_opts = [
  ssl: [
    cacertfile: String.to_charlist(ca),
    verify: :verify_peer,
    customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
  ]
]

{:ok, {{_, 200, _}, _, body}} =
  :httpc.request(:get, {String.to_charlist(url), []}, http_opts, body_format: :binary)

unless Regex.match?(~r/^kex=/m, body) do
  IO.puts(:stderr, "unexpected response")
  System.halt(1)
end

IO.binwrite(body)
