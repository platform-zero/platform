using System;
using System.Linq;
using System.Net.Http;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Duende.IdentityModel.OidcClient;
using Duende.IdentityModel.OidcClient.Results;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace P0.Media.Sso;

// Only this site's issuer, confidential client, callback and private CA are supported.
// Duende owns the authorization code exchange and S256 verifier; IdentityModel
// handles the ID token signature and standard claims. No UserInfo/account fallback.
internal static class Issuer
{
    internal const string Authority = "https://auth.p0.home.arpa/realms/p0v3";
    internal const string Origin = "https://jellyfin.p0.home.arpa";
    internal const string ClientId = "jellyfin-quick-connect";
    internal const string Callback = Origin + "/p0/media/callback";
    internal const string Protocol = Authority + "/protocol/openid-connect/";

    internal sealed class IssuerTlsException(string category) : Exception("Issuer TLS verification failed")
    {
        internal string Category { get; } = category;
    }

    internal static string RandomHandle() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    internal sealed record Session(OidcClient Client, string Nonce, SocketsHttpHandler Handler, X509Certificate2 Root) : IDisposable
    {
        public void Dispose() { Handler.Dispose(); Root.Dispose(); }
    }

    internal static async Task<Session> Create(string secret, string caPem, CancellationToken cancellationToken)
    {
        if (secret.Length != 64 || !secret.All(Uri.IsHexDigit))
            throw new InvalidOperationException("Invalid media client configuration");
        var nonce = RandomHandle();
        var root = X509Certificate2.CreateFromPem(caPem);
        // P0's per-site offline CA publishes no CRL/OCSP. Match the guest's
        // other TLS clients: validate against only this anchor, including name,
        // lifetime and purpose, without trying Internet certificate downloads.
        var chain = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        chain.CustomTrustStore.Add(root);
        var transport = new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false };
        transport.SslOptions.CertificateChainPolicy = chain;
        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // serverAuth
        var tlsError = "handshake";
        transport.SslOptions.RemoteCertificateValidationCallback = (_, _, verifiedChain, errors) =>
        {
            if (errors == SslPolicyErrors.None) return true;
            tlsError = errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch) ? "hostname"
                : verifiedChain?.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.PartialChain) == true ? "partialchain"
                : verifiedChain?.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.UntrustedRoot) == true ? "untrustedroot"
                : verifiedChain?.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.NotTimeValid) == true ? "time"
                : "chain";
            return false;
        };
        HttpClient Backchannel() => new(transport, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = 64 * 1024,
        };
        try
        {
            // Keycloak's endpoints are part of the generated contract. Fetch keys
            // only at the fixed issuer URL, with normal TLS name/chain validation.
            using var http = Backchannel();
            var jwks = await http.GetStringAsync(Protocol + "certs", cancellationToken).ConfigureAwait(false);
            var client = new OidcClient(new OidcClientOptions
            {
                Authority = Authority,
                ProviderInformation = new ProviderInformation
                {
                    IssuerName = Authority,
                    TokenEndpoint = Protocol + "token",
                    AuthorizeEndpoint = Protocol + "auth",
                    KeySet = new Duende.IdentityModel.Jwk.JsonWebKeySet(jwks),
                },
                ClientId = ClientId,
                ClientSecret = secret,
                RedirectUri = Callback,
                Scope = "openid",
                StateLength = 32,
                HttpClientFactory = _ => Backchannel(),
                ClockSkew = TimeSpan.FromSeconds(30),
                DisablePushedAuthorization = true,
                FilterClaims = false,
                LoadProfile = false,
                IdentityTokenValidator = new SignatureValidator(nonce),
            });
            return new(client, nonce, transport, root);
        }
        catch (HttpRequestException e) when (e.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            transport.Dispose(); root.Dispose(); throw new IssuerTlsException(tlsError);
        }
        catch
        {
            transport.Dispose(); root.Dispose(); throw;
        }
    }

    internal static bool IsBound(ProviderInformation? p) =>
        p is not null && p.IssuerName == Authority && p.TokenEndpoint == Protocol + "token"
        && p.AuthorizeEndpoint == Protocol + "auth";

    internal static Guid? Subject(ClaimsPrincipal? claims)
    {
        var sub = claims?.FindAll("sub").Select(c => c.Value).ToArray();
        return sub?.Length == 1 && Guid.TryParseExact(sub[0], "D", out var id)
            && id != Guid.Empty && id.ToString("D") == sub[0] ? id : null;
    }

    internal sealed class SignatureValidator(string nonce) : IIdentityTokenValidator
    {
        public async Task<IdentityTokenValidationResult> ValidateAsync(string token, OidcClientOptions options,
            CancellationToken cancellationToken = default)
        {
            if (!IsBound(options.ProviderInformation) || options.ClientId != ClientId || options.RedirectUri != Callback
                || options.ProviderInformation.KeySet is null || string.IsNullOrEmpty(token) || token.Length > 8192)
                return new() { Error = "Unverified media login" };
            var keys = new JsonWebKeySet(JsonSerializer.Serialize(options.ProviderInformation.KeySet)).GetSigningKeys();
            var verified = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
            {
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                IssuerSigningKeys = keys,
                RequireSignedTokens = true,
                ValidateIssuerSigningKey = true,
                ValidateIssuer = true,
                ValidIssuer = Authority,
                ValidateAudience = true,
                ValidAudience = ClientId,
                IgnoreTrailingSlashWhenValidatingAudience = false,
                RequireExpirationTime = true,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromSeconds(30),
            }).ConfigureAwait(false);
            if (!verified.IsValid || verified.SecurityToken is not JsonWebToken jwt
                || !jwt.Audiences.SequenceEqual([ClientId]))
                return new() { Error = "Unverified media login" };
            var principal = new ClaimsPrincipal(verified.ClaimsIdentity);
            var issuedFor = principal.FindAll("azp").Select(c => c.Value).ToArray();
            if ((issuedFor.Length > 0 && !issuedFor.SequenceEqual([ClientId]))
                || !principal.FindAll("nonce").Select(c => c.Value).SequenceEqual([nonce])
                || Subject(principal) is null)
                return new() { Error = "Unverified media login" };
            return new() { User = principal, SignatureAlgorithm = SecurityAlgorithms.RsaSha256 };
        }
    }
}
