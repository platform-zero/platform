// Compiled into the pinned DoneTick backend's internal/user package, SSO image only.
package user

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"donetick.com/core/config"
	uModel "donetick.com/core/internal/user/model"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
)

const issuer = "https://auth.p0.home.arpa/realms/p0v3"
const protocol = issuer + "/protocol/openid-connect"
const clientID = "donetick"
const origin = "https://donetick.p0.home.arpa"
const callback = origin + "/auth/oauth2"

var verifierSyntax = regexp.MustCompile(`^[A-Za-z0-9_~.\-]{43,128}$`)

// Only the isolated signup initializer receives the commissioned UUID. A
// display name, email, Keycloak group or client-submitted username is not a key.
func subjectKey(sub string) string {
	id, err := uuid.Parse(sub)
	if err != nil || id == uuid.Nil || id.String() != sub {
		return ""
	}
	return issuer + "#" + sub
}

func (h *Handler) subjectCallback(cfg *config.Config) gin.HandlerFunc {
	if !cfg.DisablePasswordAuth || !cfg.IsUserCreationDisabled || !cfg.OAuth2Config.PKCE || cfg.OAuth2Config.ClientID != clientID || cfg.OAuth2Config.RedirectURL != callback || cfg.OAuth2Config.AuthURL != protocol+"/auth" || cfg.OAuth2Config.TokenURL != protocol+"/token" || cfg.OAuth2Config.ClientSecret == "" {
		panic("invalid serving SSO policy")
	}
	// The serving container mounts the issuer CA. Do not follow redirects to
	// another endpoint with client credentials, codes or a verifier.
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), protocol+"/certs")
	validator := oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}})
	flow := oauth2.Config{ClientID: clientID, ClientSecret: cfg.OAuth2Config.ClientSecret, RedirectURL: callback, Endpoint: oauth2.Endpoint{TokenURL: protocol + "/token", AuthStyle: oauth2.AuthStyleInHeader}}
	return func(c *gin.Context) {
		var req struct {
			Code     string `json:"code"`
			Verifier string `json:"verifier"`
			Redirect string `json:"redirect_uri"`
			State    string `json:"state"`
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
		if c.ShouldBindJSON(&req) != nil || req.Code == "" || req.State == "" || req.Redirect != callback || !verifierSyntax.MatchString(req.Verifier) {
			c.Status(400)
			return
		}
		ctx := oidc.ClientContext(c.Request.Context(), client)
		tok, err := flow.Exchange(ctx, req.Code, oauth2.VerifierOption(req.Verifier))
		if err != nil {
			c.Status(401)
			return
		}
		raw, _ := tok.Extra("id_token").(string)
		id, err := validator.Verify(ctx, raw)
		if err != nil || subjectKey(id.Subject) == "" {
			c.Status(401)
			return
		}
		account, err := h.userRepo.BySiteIdentity(ctx, subjectKey(id.Subject))
		if err != nil || account.Disabled || account.MFAEnabled || account.UserType == uModel.UserTypeChild {
			c.Status(403)
			return
		}
		// No local MFA bypass: accounts requiring an additional DoneTick factor
		// are not supported by this entry. Keycloak enforces issuer enrollment.
		result, err := h.tokenService.GenerateTokens(ctx, &uModel.UserDetails{User: *account})
		if err != nil {
			c.Status(500)
			return
		}
		c.Header("Cache-Control", "no-store")
		c.SetCookie("refresh_token", result.RefreshToken, int(h.tokenService.RefreshTokenExpiry().Seconds()), "/", "", true, true)
		c.JSON(200, result)
	}
}
