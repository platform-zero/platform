package user

import (
	"context"
	"path/filepath"
	"testing"

	"donetick.com/core/config"
	model "donetick.com/core/internal/user/model"
	repo "donetick.com/core/internal/user/repo"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestSiteIdentityBelongsToOriginalAccount(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "site.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.AutoMigrate(&model.User{}, &model.UserNotificationTarget{}); err != nil {
		t.Fatal(err)
	}
	if err = db.Exec("CREATE TABLE circles (id INTEGER PRIMARY KEY, webhook_url TEXT)").Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r := repo.NewUserRepository(db, &config.Config{})
	sub := subjectKey("0023bf63-464f-457f-be57-4796b3dc2654")
	if sub == "" || subjectKey("a display name") != "" {
		t.Fatal("expected a canonical subject")
	}
	a, err := r.CreateUser(ctx, &model.User{Username: "member", Email: "test@members.invalid", SiteIdentity: &sub})
	if err != nil {
		t.Fatal(err)
	}
	u, err := r.BySiteIdentity(ctx, sub)
	if err != nil || u.ID != a.ID {
		t.Fatal("bound identity not found", err)
	}
	other := subjectKey("5977de70-023d-4ee3-9c8c-40f09bfa7d58")
	a.SiteIdentity = &other
	a.DisplayName = "Renamed"
	if err = r.UpdateUser(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err = r.BySiteIdentity(ctx, other); err == nil {
		t.Fatal("ordinary profile update changed identity")
	}
	if _, err = r.BySiteIdentity(ctx, a.Email); err == nil {
		t.Fatal("email was an identity")
	}
	u, err = r.BySiteIdentity(ctx, sub)
	if err != nil || u.ID != a.ID || u.DisplayName != "Renamed" {
		t.Fatal("profile change lost binding")
	}
	if _, err = r.CreateUser(ctx, &model.User{Username: "second", Email: "test2@members.invalid", SiteIdentity: &sub}); err == nil {
		t.Fatal("duplicate subject admitted")
	}
}
