"""Tests for 0.3.0 features."""

from __future__ import annotations

from apparmor_audit.audit import audit_profile_text


def test_v030_new_dangerous_paths_and_capabilities() -> None:
    text = """profile demo {
  capability audit_read,
  /etc/kubernetes/admin.conf r,
  /run/podman/podman.sock rw,
  /etc/shadow- r,
}
"""
    codes = {(f.code, f.message) for f in audit_profile_text(text).findings}
    joined = "\n".join(message for _, message in codes)
    assert "/etc/kubernetes/admin.conf" in joined
    assert "/run/podman/podman.sock" in joined
    assert "capability audit_read" in joined
    assert "/etc/shadow-" in joined
