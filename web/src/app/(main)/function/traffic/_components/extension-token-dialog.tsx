"use client";

import * as React from "react";

import { CopyIcon, KeyRoundIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";

// ExtensionTokenButton mints the token the traffic capture browser extension
// uses. The token can only upload captured traffic, so the extension never
// holds the operator's session. It is shown once and never stored here.
export function ExtensionTokenButton() {
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [minted, setMinted] = React.useState<{ token: string; expires_at: string } | null>(null);

  React.useEffect(() => {
    if (!open) setMinted(null);
  }, [open]);

  function create() {
    setBusy(true);
    api
      .trafficExtensionTokenCreate()
      .then(setMinted)
      .catch((err) => toast.error(t("Could not create the token: {error}", { error: (err as Error).message })))
      .finally(() => setBusy(false));
  }

  function revoke() {
    setBusy(true);
    api
      .trafficExtensionTokensRevoke()
      .then(() => {
        setMinted(null);
        toast.success(t("All extension tokens revoked"));
      })
      .catch((err) => toast.error(t("Could not revoke the tokens: {error}", { error: (err as Error).message })))
      .finally(() => setBusy(false));
  }

  function copy() {
    if (!minted) return;
    navigator.clipboard
      .writeText(minted.token)
      .then(() => toast.success(t("Token copied")))
      .catch(() => toast.error(t("Copy failed")));
  }

  return (
    <>
      <Button variant="outline" size="sm" className="h-8" onClick={() => setOpen(true)}>
        <KeyRoundIcon className="size-3.5" />
        {t("Extension token")}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("Browser extension token")}</DialogTitle>
            <DialogDescription>
              {t(
                "Paste this token into the traffic capture extension. It can only upload captured traffic, expires after 90 days, and stops working when you change the password or revoke extension tokens.",
              )}
            </DialogDescription>
          </DialogHeader>
          {minted ? (
            <div className="flex flex-col gap-2 py-2">
              <div className="flex gap-2">
                <Input readOnly value={minted.token} className="font-mono text-xs" onFocus={(e) => e.target.select()} />
                <Button variant="outline" size="icon" aria-label={t("Copy")} onClick={copy}>
                  <CopyIcon className="size-4" />
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">
                {t("Expires {date}. It is shown only once.", { date: formatShortDateTime(minted.expires_at) })}
              </p>
            </div>
          ) : null}
          <DialogFooter className="gap-2 sm:justify-between">
            <Button variant="ghost" disabled={busy} onClick={revoke}>
              {t("Revoke all extension tokens")}
            </Button>
            <Button disabled={busy} onClick={create}>
              {busy ? <Loader2Icon className="size-4 animate-spin" /> : null}
              {minted ? t("Create another") : t("Create token")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
