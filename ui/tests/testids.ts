import { readFileSync } from "node:fs";
import { join } from "node:path";

// Single source of truth for `data-testid` values, shared verbatim
// with the Rust UI via `ui/branding/testids.json`. The Rust side
// declares matching `pub(crate) const`s in `ui/src/testid.rs` and
// asserts agreement via a unit test (`testid::tests::json_matches_rust_consts`).
//
// Use the exported `TID` map in Playwright specs as
// `[data-testid="${TID.fmIdRow}"]` so a rename in either source
// trips one place instead of N call sites.
interface TestIds {
  fmMigrationStatus: string;
  fmMigrationUnreachable: string;
  fmMigrationRestore: string;
  fmMigrationNotice: string;
  fmMigrationBackup: string;
  fmMigrationDismiss: string;
  fmMigrationReport: string;
  fmOrphanGroup: string;
  fmOrphanTarget: string;
  fmOrphanMove: string;
  fmOrphanDiscard: string;
  fmOrphanDiscardConfirm: string;
  fmOrphanDiscardSubmit: string;
  fmOrphanDiscardCancel: string;
  fmConfirmIdentity: string;
  fmConfirmIdentitySubmit: string;
  fmConfirmIdentityCancel: string;
  fmApp: string;
  fmAvatar: string;
  fmLogout: string;
  fmSearch: string;
  fmComposeBtn: string;
  fmHamburger: string;
  fmBack: string;
  fmList: string;
  fmMsgCard: string;
  fmDraftCard: string;
  fmSentCard: string;
  fmArchiveCard: string;
  fmReply: string;
  fmDelete: string;
  fmArchive: string;
  fmSentBody: string;
  fmSentDelete: string;
  fmSentDelivery: string;
  fmSentFingerprint: string;
  fmSentForward: string;
  fmSentReply: string;
  fmSentResend: string;
  fmArchiveBody: string;
  fmArchiveDelete: string;
  fmArchiveReply: string;
  fmArchiveUnarchive: string;
  fmComposeSheet: string;
  fmSend: string;
  fmComposeAutocomplete: string;
  fmComposeAutocompleteItem: string;
  // Threading (#270)
  fmThreadRow: string;
  fmThreadExpand: string;
  fmThreadContainer: string;
  fmThreadGroup: string;
  fmThreadViewSelect: string;
  // In-app storybook host (example-data builds only, gated on ?story=).
  fmStorybook: string;
  // Per-message "Add sender to address book" (rendered on a VerifiedUnknown
  // sender, in both OpenMessage and threaded rows).
  fmAddToAb: string;
  fmToast: string;
  fmActionCreate: string;
  fmActionImport: string;
  fmCreateAliasInput: string;
  fmCreateConfirm: string;
  fmCreateSubmit: string;
  fmCreateBackupNow: string;
  fmCreateDiscard: string;
  fmVerifyCheck: string;
  fmRestoreFile: string;
  fmRestoreSubmit: string;
  fmRestorePaste: string;
  fmRestoreError: string;
  fmRestoreAlias: string;
  fmRestoreExisting: string;
  fmBackupModal: string;
  fmBackupWaiting: string;
  fmBackupPanel: string;
  fmBackupEntryTitle: string;
  fmBackupKey: string;
  fmBackupKeyMasked: string;
  fmBackupReveal: string;
  fmBackupCopy: string;
  fmBackupDownload: string;
  fmBackupStatus: string;
  fmBackupSaved: string;
  fmBackupSavedNote: string;
  fmSettingsBackup: string;
  fmSettingsBackupBanner: string;
  fmSettingsRevokeExport: string;
  fmSettingsBtn: string;
  fmSettingsNavItem: string;
  fmSettingsBack: string;
  fmIdRow: string;
  fmIdOpen: string;
  fmIdCreate: string;
  fmIdBackup: string;
  fmIdRestore: string;
  fmIdRename: string;
  fmIdShare: string;
  fmIdDelete: string;
  fmIdUnfinishedDelete: string;
  fmIdFinishDelete: string;
  fmIdRepairStorage: string;
  fmIdRepairStorageNote: string;
  fmIdRepairList: string;
  fmIdRepairListNote: string;
  fmRenameInput: string;
  fmRenameSubmit: string;
  fmDeleteConfirmInput: string;
  fmDeleteConfirmSubmit: string;
  fmDeleteConfirmCancel: string;
  fmShareModal: string;
  fmShareCopy: string;
  fmContactImport: string;
  fmImportContactModal: string;
  fmImportFp: string;
  fmImportSubmit: string;
  fmContactRename: string;
  fmContactRenameInput: string;
  fmContactRenameSubmit: string;
  fmContactSetAside: string;
  fmContactVerify: string;
  fmVerifyContactModal: string;
  fmVerifyContactSubmit: string;
  fmContactsImportBtn: string;
  fmContactsShareBtn: string;
  fmAftVerifiedSkipToggle: string;
  fmV2Address: string;
  fmV2InboxState: string;
  fmV2InviteCreate: string;
  fmV2InviteText: string;
  fmV2AddInput: string;
  fmV2AddName: string;
  fmV2AddSubmit: string;
  fmV2AddResult: string;
  fmV2LabelWarning: string;
  fmV2ContactRow: string;
  fmV2PassHeld: string;
  fmV2PassIssued: string;
  fmV2Revoke: string;
  fmV2RecipientNote: string;
  fmV2GhostBadge: string;
  fmV2Outcome: string;
  fmV2ForeignWarning: string;
  fmV2QuarantineMode: string;
  fmV2GhostPanel: string;
  fmV2GhostUse: string;
  fmV2GhostPicker: string;
  fmV2GhostTier: string;
  fmV2GhostGet: string;
  fmV2GhostGetLink: string;
  fmV2GhostRecheck: string;
  fmV2GhostDisclosure: string;
  fmV2Queue: string;
  fmV2QueueRow: string;
  fmV2QueueAccept: string;
  fmV2QueueDrop: string;
  fmV2QueueTip: string;
  fmV2QueueDropped: string;
  fmV2NotContact: string;
  fmV2QueuePetname: string;
  fmV2QueueConfirm: string;
}

export const TID: TestIds = JSON.parse(
  readFileSync(join(__dirname, "..", "branding", "testids.json"), "utf8"),
);
