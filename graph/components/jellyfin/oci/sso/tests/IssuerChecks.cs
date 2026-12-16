using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using Duende.IdentityModel.Client;
using Duende.IdentityModel.OidcClient;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using P0.Media.Sso;

// Tests the validator on fresh test-only keys. No network or server identities.
internal static class IssuerChecks
{
    private static void OperatorRoster()
    {
        var owner = Guid.NewGuid();
        var mode = Roster.DecodeProfile("media-owner-v1.0\n");
        var full = Roster.DecodeProfile("media-full-v1.0\n");
        if (mode != Roster.Mode.Operator || full != Roster.Mode.Full) throw new InvalidOperationException("wrong profile");
        void Check(Dictionary<string,Guid> input, Roster.Mode profile, bool expected)
        {
            using var data = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(input));
            bool accepted;
            try { accepted = Roster.DecodeRoster(data,profile)["owner"] == owner; }
            catch (InvalidOperationException) { accepted = false; }
            if (accepted != expected) throw new InvalidOperationException("roster mode boundary refused");
        }
        var one = new Dictionary<string,Guid> { ["owner"] = owner };
        var scoped = new Dictionary<string,Guid>(one) { ["viewer"] = Guid.NewGuid(), ["visitor"] = Guid.NewGuid() };
        var cases = new Dictionary<string,Guid>(one) { ["web-viewer"] = Guid.NewGuid(), ["web-visitor"] = Guid.NewGuid(),
            ["phone-viewer"] = Guid.NewGuid(), ["phone-visitor"] = Guid.NewGuid() };
        Check(one, mode, true); Check(one, full, false); Check(scoped, mode, false); Check(cases, mode, false);
        Check(scoped, Roster.Mode.Scoped, true); Check(cases, full, true);
        Console.WriteLine("PASS media roster: operator profile accepts one owner and rejects scoped and case actors");
    }

    public static async Task Main()
    {
        OperatorRoster();
        using var rsa = RSA.Create(2048);
        using var other = RSA.Create(2048);
        var signing = new RsaSecurityKey(rsa) { KeyId = "disposable" };
        var unrelated = new RsaSecurityKey(other) { KeyId = "other-disposable" };
        var nonce = Issuer.RandomHandle();
        var sub = Guid.NewGuid();
        var key = JsonWebKeyConverter.ConvertFromRSASecurityKey(signing);
        var publicSet = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"disposable\",\"n\":\"" + key.N + "\",\"e\":\"" + key.E + "\"}]}";
        var options = new OidcClientOptions
        {
            ClientId = Issuer.ClientId,
            RedirectUri = Issuer.Callback,
            ProviderInformation = new ProviderInformation
            {
                IssuerName = Issuer.Authority,
                TokenEndpoint = Issuer.Protocol + "token",
                AuthorizeEndpoint = Issuer.Protocol + "auth",
                KeySet = new Duende.IdentityModel.Jwk.JsonWebKeySet(publicSet),
            },
        };
        string Make(SecurityKey signer, string issuer, string audience, string subject, string challenge, DateTime expiry,
            string algorithm = SecurityAlgorithms.RsaSha256, string? authorizedParty = null)
        {
            var now = DateTime.UtcNow;
            var claims = new Dictionary<string, object> { ["sub"] = subject, ["nonce"] = challenge };
            if (authorizedParty is not null) claims["azp"] = authorizedParty;
            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = issuer, Audience = audience, Claims = claims, IssuedAt = now.AddMinutes(-15),
                NotBefore = now.AddMinutes(-15), Expires = expiry, SigningCredentials = new(signer, algorithm),
            };
            return new JsonWebTokenHandler().CreateToken(descriptor);
        }
        options.Scope = "openid";
        options.StateLength = 32;
        options.DisablePushedAuthorization = true;
        var flow = await new OidcClient(options).PrepareLoginAsync(new Parameters { { "nonce", nonce } });
        var url = new Uri(flow.StartUrl);
        var query = QueryHelpers.ParseQuery(url.Query);
        var expected = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(flow.CodeVerifier)));
        if (flow.IsError || flow.State.Length != 43 || url.GetLeftPart(UriPartial.Path) != Issuer.Protocol + "auth"
            || query["state"].ToString() != flow.State || query["nonce"].ToString() != nonce
            || query["code_challenge_method"].ToString() != "S256" || query["code_challenge"].ToString() != expected
            || query["redirect_uri"].ToString() != Issuer.Callback || query["client_id"].ToString() != Issuer.ClientId)
            throw new InvalidOperationException("incorrect media authorization parameters");
        var check = new Issuer.SignatureValidator(nonce);
        var future = DateTime.UtcNow.AddMinutes(2);
        async Task Expect(string label, string token, bool allow)
        {
            var r = await check.ValidateAsync(token, options);
            if (allow ? r.IsError || Issuer.Subject(r.User) != sub : !r.IsError)
                throw new InvalidOperationException("unexpected validator decision: " + label);
        }
        var valid = Make(signing, Issuer.Authority, Issuer.ClientId, sub.ToString("D"), nonce, future);
        await Expect("valid", valid, true);
        await Expect("other signer", Make(unrelated, Issuer.Authority, Issuer.ClientId, sub.ToString("D"), nonce, future), false);
        await Expect("other algorithm", Make(signing, Issuer.Authority, Issuer.ClientId, sub.ToString("D"), nonce, future, SecurityAlgorithms.RsaSha384), false);
        await Expect("other realm", Make(signing, Issuer.Authority + "-other", Issuer.ClientId, sub.ToString("D"), nonce, future), false);
        await Expect("other client", Make(signing, Issuer.Authority, "other-client", sub.ToString("D"), nonce, future), false);
        await Expect("different authorized party", Make(signing, Issuer.Authority, Issuer.ClientId, sub.ToString("D"), nonce, future, authorizedParty: "other-client"), false);
        await Expect("other nonce", Make(signing, Issuer.Authority, Issuer.ClientId, sub.ToString("D"), Issuer.RandomHandle(), future), false);
        await Expect("email is not a subject", Make(signing, Issuer.Authority, Issuer.ClientId, "display@example.invalid", nonce, future), false);
        await Expect("expired", Make(signing, Issuer.Authority, Issuer.ClientId, sub.ToString("D"), nonce, DateTime.UtcNow.AddMinutes(-2)), false);
        options.ProviderInformation.TokenEndpoint += "/other";
        await Expect("unbound token endpoint", valid, false);
        Console.WriteLine("PASS media issuer: offline S256 parameters, 1 accepted assertion and 9 boundary refusals; no network");
    }
}
