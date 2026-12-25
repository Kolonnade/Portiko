package provider

import (
	"bytes"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Portiko/internal/store"
	"github.com/Kolonnade/Portiko/profile"
)

// textSizePages renders every page with long names and addresses.
func textSizePages(t *testing.T) map[string]string {
	t.Helper()
	tmpl := template.Must(template.ParseFS(builtinTemplates, "templates/*.html"))
	const name, mail = "Maximiliana Featherstonehaugh", "maximiliana.featherstonehaugh@correspondence.example.org"
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	accounts := []accountView{{Ordinal: 0, Name: name, Emoji: "🦊", Default: true, Current: true}, {Ordinal: 1, Emoji: "🐢"}}
	base := func(more map[string]any) map[string]any {
		m := map[string]any{"Base": "", "ServiceName": "Family Help Desk", "Account": 0, "SID": "s", "HeldUntil": &now, "MinPassword": 10,
			"ReauthPassword": true, "ReauthUntil": now, "Primary": mail, "MaxNameLen": 40, "Signal": nil, "Passwords": true}
		for k, v := range more {
			m[k] = v
		}
		return m
	}
	out := map[string]string{}
	for _, p := range []struct {
		name, tmpl string
		data       map[string]any
	}{
		{"signin", "signin.html", base(map[string]any{"CodeRequired": true, "EmailFrom": mail, "ReturnTo": "", "AuthRequestID": "", "FlowID": "", "Adding": true})},
		{"signin-approved", "signin.html", base(map[string]any{"Approved": mail, "Recovering": true, "ReturnTo": "", "AuthRequestID": "", "FlowID": ""})},
		{"chooser", "chooser.html", base(map[string]any{"Mode": "choose", "ClientName": "Family Help Desk", "AuthRequestID": "a", "Accounts": accounts})},
		{"stale", "chooser.html", base(map[string]any{"Mode": "stale", "Accounts": accounts})},
		{"message", "chooser.html", base(map[string]any{"Mode": "message", "Title": "This sign-in link has expired", "Body": "Go back to the site you were signing in to and try again."})},
		{"passkeys", "passkeys.html", base(map[string]any{"Passkeys": []passkeyView{{ID: 1, Name: name, Provider: "iCloud Keychain", CreatedAt: now, LastUsedAt: &now}}, "Password": &store.Password{UpdatedAt: now}})},
		{"emails", "emails.html", base(map[string]any{"Emails": []emailView{{ID: 1, Email: mail, Primary: true, VerifiedAt: now}, {ID: 2, Email: "a" + mail, VerifiedAt: now}}, "Max": 5, "CanAdd": true, "NoMail": false})},
		{"home", "home.html", base(map[string]any{"IsDefault": false, "Name": name, "Emoji": "🦊", "AvatarKey": "fox", "Accounts": accounts, "CanAdd": true, "Sites": []site{{Name: "Family Help Desk", URL: "https://help.example.org/", Host: "familyhelpdesk.correspondence.example.org"}}, "ProfileVersion": now})},
		{"profile", "profile.html", base(map[string]any{"DisplayName": name, "Avatar": "fox", "Avatars": profile.Avatars})},
	} {
		var b bytes.Buffer
		if err := tmpl.ExecuteTemplate(&b, p.tmpl, p.data); err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		out[p.name] = b.String()
	}
	return out
}

// The pages follow the reader's text size: no font is set in pixels, and an
// iPhone's own setting is asked for.
func TestPagesFollowTextSize(t *testing.T) {
	fixed := regexp.MustCompile(`font(-size)?:[^;}]*\dp[xt]`)
	for name, page := range textSizePages(t) {
		if m := fixed.FindString(page); m != "" {
			t.Errorf("%s sets a fixed size: %s", name, m)
		}
		if !strings.Contains(page, "html { font: -apple-system-body; }") || !strings.Contains(page, "font: 1rem/1.6") {
			t.Errorf("%s doesn't follow the iPhone's text size", name)
		}
		if strings.Contains(page, "user-scalable") || strings.Contains(page, "maximum-scale") {
			t.Errorf("%s limits zooming", name)
		}
	}
}

// With every part of every page shown at once, nothing is wider than the
// screen or cut off: on phones at the iPhone's largest text size (53 px), and
// in a 1280 px window at 300% zoom. Needs a browser: CHROME=/path/to/chrome.
func TestPagesFitAtLargeText(t *testing.T) {
	chrome := os.Getenv("CHROME")
	if chrome == "" {
		t.Skip("set CHROME to a Chrome or Chromium to run this")
	}
	dir := t.TempDir()
	if keep := os.Getenv("SCREENSHOTS"); keep != "" {
		dir = keep
	}
	script := regexp.MustCompile(`(?s)<script.*?</script>`)
	// An iframe is as wide as we say; a window has a smallest width.
	const probe = `<script>
document.querySelectorAll('[hidden]').forEach(e => { e.hidden = false; });
document.querySelectorAll('.step').forEach(e => e.classList.add('on'));
const bad = [], w = document.documentElement.clientWidth;
if (document.documentElement.scrollWidth > w) bad.push('page is ' + document.documentElement.scrollWidth + ' wide');
document.querySelectorAll('body *').forEach(e => {
  const r = e.getBoundingClientRect();
  if (!r.width || e.matches('script, style, .tile *')) return;
  if (e.matches('dialog') && (r.top < 0 || r.bottom > innerHeight)) bad.push('the dialog is taller than the screen');
  if (r.right > w + 1 || r.left < -1) bad.push(e.tagName + ' ' + Math.round(r.left) + '-' + Math.round(r.right));
  if (e.matches('a > span, button > span') && e.textContent.trim().length > 3 && r.width < 2 * parseFloat(getComputedStyle(e).fontSize)) bad.push('squeezed: ' + e.textContent.trim().slice(0, 30));
  if (e.matches('button, a, p, h1, h2, li, .title') && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== 'inline') bad.push(e.tagName + ' text is cut: ' + e.textContent.trim().slice(0, 30));
});
if (typeof askPassword === 'function' && !document.querySelector('dialog[open]')) bad.push('no dialog');
parent.postMessage(bad.join('; ') || 'fits', '*');
</script>`
	rendered := textSizePages(t)
	pages := map[string]string{}
	for name, page := range rendered {
		pages[name] = script.ReplaceAllString(page, "")
	}
	// reauth.html's script makes the dialog that confirms a change.
	for _, block := range script.FindAllString(rendered["passkeys"], -1) {
		if strings.Contains(block, "function askPassword") {
			pages["confirm"] = pages["passkeys"] + block + "<script>askPassword();</script>"
		}
	}
	if pages["confirm"] == "" {
		t.Fatal("the passkeys page has no dialog to confirm a change")
	}
	for _, size := range []struct {
		name        string
		width, font string
	}{{"iphone-largest", "390", "53"}, {"small-iphone-largest", "320", "53"}, {"zoom-300", "427", "16"}, {"default", "390", "17"}} {
		for name, page := range pages {
			t.Run(size.name+"/"+name, func(t *testing.T) {
				page += `<style>html { font-size: ` + size.font + `px; }</style>` + probe
				outer := `<!doctype html><body style="margin:0"><p id="r">none</p><iframe style="border:0;width:` + size.width + `px;height:` + map[bool]string{true: "844", false: "3000"}[name == "confirm"] + `px" srcdoc="` +
					template.HTMLEscapeString(page) + `"></iframe><script>onmessage = e => { document.getElementById('r').textContent = 'RESULT ' + e.data + ' END'; };</script>`
				file := filepath.Join(dir, size.name+"-"+name+".html")
				if err := os.WriteFile(file, []byte(outer), 0o600); err != nil {
					t.Fatal(err)
				}
				args := []string{"--headless", "--use-mock-keychain", "--password-store=basic", "--disable-gpu", "--hide-scrollbars",
					"--user-data-dir=" + t.TempDir(), "--window-size=" + size.width + ",3000", "--virtual-time-budget=2000"}
				if os.Getenv("SCREENSHOTS") != "" {
					_ = exec.Command(chrome, append(args, "--screenshot="+strings.TrimSuffix(file, ".html")+".png", "file://"+file)...).Run()
				}
				got, err := exec.Command(chrome, append(args, "--dump-dom", "file://"+file)...).Output()
				if err != nil {
					t.Fatal(err)
				}
				_, res, _ := strings.Cut(string(got), "RESULT ")
				if res, _, _ = strings.Cut(res, " END"); res != "fits" {
					t.Errorf("%q", res)
				}
			})
		}
	}
}
