#!/usr/bin/env escript
%% One HTTPS GET using Erlang's inets/ssl applications and the test CA.
main(Args) ->
    Url = case Args of
        [U | _] -> U;
        _ -> "https://subject:8443/cdn-cgi/trace"
    end,
    Ca = case os:getenv("PQ_INDEX_CA") of
        false -> "/harness/tls/tls.crt";
        Value -> Value
    end,
    application:ensure_all_started(inets),
    application:ensure_all_started(ssl),
    BaseSsl = [
        {cacertfile, Ca},
        {verify, verify_peer},
        {customize_hostname_check, [
            {match_fun, public_key:pkix_verify_hostname_match_fun(https)}
        ]}
    ],
    SslOpts = case {os:getenv("PQ_CLIENT_CERT"), os:getenv("PQ_CLIENT_KEY")} of
        {Cert, Key} when is_list(Cert), is_list(Key) ->
            [{certfile, Cert}, {keyfile, Key} | BaseSsl];
        _ -> BaseSsl
    end,
    HttpOpts = [{ssl, SslOpts}],
    {ok, {{_, 200, _}, _, Body}} = httpc:request(get, {Url, []}, HttpOpts,
                                                 [{body_format, binary}]),
    case re:run(Body, "^kex=", [multiline]) of
        {match, _} ->
            io:put_chars(Body);
        nomatch ->
            io:format(standard_error, "unexpected response~n", []),
            halt(1)
    end.
