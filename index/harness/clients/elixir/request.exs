# One HTTPS GET using Elixir's httpc/ssl standard library and the test CA.
url = List.first(System.argv()) || "https://subject:8443/cdn-cgi/trace"
ca = System.get_env("PQ_INDEX_CA") || "/harness/tls/tls.crt"

:inets.start()
:ssl.start()
ssl_opts =
  [
    cacertfile: String.to_charlist(ca),
    verify: :verify_peer,
    customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
  ]
  |> then(fn opts ->
    case {System.get_env("PQ_CLIENT_CERT"), System.get_env("PQ_CLIENT_KEY")} do
      {cert, key} when is_binary(cert) and is_binary(key) ->
        [certfile: String.to_charlist(cert), keyfile: String.to_charlist(key)] ++ opts
      _ -> opts
    end
  end)
http_opts = [ssl: ssl_opts]

{:ok, {{_, 200, _}, _, body}} =
  :httpc.request(:get, {String.to_charlist(url), []}, http_opts, body_format: :binary)

unless Regex.match?(~r/^kex=/m, body) do
  IO.puts(:stderr, "unexpected response")
  System.halt(1)
end

IO.binwrite(body)
