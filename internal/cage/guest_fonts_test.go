package cage

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestGuestStartInstallsValidColorEmojiFontconfig(t *testing.T) {
	const startMarker = "cat >\"$cage_emoji_conf\" <<'FONTCONFIG'\n"
	const endMarker = "\nFONTCONFIG\nif ! cmp -s \"$cage_emoji_conf\" /etc/fonts/conf.d/55-cage-color-emoji.conf"

	start := strings.Index(guestStart, startMarker)
	if start < 0 {
		t.Fatal("55-cage-color-emoji.conf heredoc not found in guest-start.sh")
	}
	body := guestStart[start+len(startMarker):]
	end := strings.Index(body, endMarker)
	if end < 0 {
		t.Fatal("55-cage-color-emoji.conf heredoc terminator not found in guest-start.sh")
	}
	xmlText := body[:end]

	dec := xml.NewDecoder(strings.NewReader(xmlText))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid fontconfig XML: %v", err)
		}
	}

	for _, want := range []string{
		"<family>Liberation Sans</family>",
		"<family>Liberation Serif</family>",
		"<family>Liberation Mono</family>",
		`<match target="scan">`,
		"<string>DejaVu</string>",
		"<range><int>0x1F000</int><int>0x1FAFF</int></range>",
		"<int>0x2615</int>",
		"<int>0x26A1</int>",
	} {
		if !strings.Contains(xmlText, want) {
			t.Fatalf("55-cage-color-emoji.conf missing %q", want)
		}
	}
	for _, forbidden := range []string{"0x0030", "0x30", "0x0023", "0x23", "0x002A", "0x2A"} {
		if strings.Contains(strings.ToUpper(xmlText), strings.ToUpper(forbidden)) {
			t.Fatalf("55-cage-color-emoji.conf must not strip ASCII keycap base %q", forbidden)
		}
	}
	if !strings.Contains(guestStart, "sudo fc-cache -f /usr/share/fonts/truetype/dejavu") {
		t.Fatal("guest-start.sh must refresh the DejaVu fontconfig cache after installing the scan rule")
	}
}
