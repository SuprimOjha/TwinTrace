/**
 * TwinTrace Google OAuth scope catalogue.
 *
 * Rule-based, maintainable classification of Google OAuth 2.0 scopes.
 * Scope identifiers, services and capability descriptions follow Google's
 * public OAuth documentation:
 *   https://developers.google.com/identity/protocols/oauth2/scopes
 *
 * Every entry states WHAT the permission allows in plain language. TwinTrace
 * never claims a permission proves misuse - sensitivity is about what an
 * application *could* access, not what it *does* with it.
 *
 * This file is the canonical source. `client/src/lib/scopeCatalogue.js` and
 * `extension/catalogue.js` are generated copies guarded by a unit test
 * (server/test/unit/scope_catalogue.test.js) that fails when they diverge.
 */

export const SENSITIVITY_LEVELS = ["informational", "low", "medium", "high", "critical"];

export const DATA_CATEGORIES = [
  "basic_identity",
  "profile_information",
  "email_address",
  "email_metadata",
  "email_content",
  "email_sending",
  "account_settings",
  "drive_metadata",
  "drive_content",
  "app_drive_folder",
  "calendar_information",
  "contact_information",
  "photos_media",
  "documents_sheets",
  "tasks",
  "meetings",
  "video_content",
  "cloud_infrastructure",
  "administrative",
  "financial",
  "analytics_data",
  "site_data",
  "unknown"
];

export const ACCESS_TYPES = ["sign_in", "read", "write", "read_write", "send", "manage", "admin"];

export const GOOGLE_DOCS = {
  master: "https://developers.google.com/identity/protocols/oauth2/scopes",
  gmail: "https://developers.google.com/gmail/api/auth/scopes",
  drive: "https://developers.google.com/drive/api/guides/api-specific-auth",
  calendar: "https://developers.google.com/calendar/api/guides/auth",
  people: "https://developers.google.com/people/v1/how-tos/authorizing",
  photos: "https://developers.google.com/photos/library/guides/authorization",
  tasks: "https://developers.google.com/tasks/firstapp",
  sheets: "https://developers.google.com/sheets/api/guides/authorizing",
  docsApi: "https://developers.google.com/docs/api/guides/authorizing",
  meet: "https://developers.google.com/meet/api/guides/oauth",
  youtube: "https://developers.google.com/youtube/v3/guides/auth",
  adminSdk: "https://developers.google.com/admin-sdk/directory/v1/guides/authorizing",
  cloudPlatform: "https://cloud.google.com/docs/authentication",
  bigquery: "https://cloud.google.com/bigquery/docs/authorization",
  adsense: "https://developers.google.com/adsense/management/authenticating",
  play: "https://developers.google.com/android-publisher/authorization"
};

const S = (entry) => Object.freeze(entry);

// The catalogue body lives in a single canonical block. Generated copies in
// client/src/lib/scopeCatalogue.js and extension/catalogue.js embed the exact
// same block and are kept in sync by scripts/gen-catalogue.mjs; a unit test
// fails when they diverge.
const __CATALOGUE__ = [
  // ---- OpenID Connect / basic identity -------------------------------------
  S({
    id: "openid",
    service: "Google Sign-In",
    category: "basic_identity",
    access: "sign_in",
    sensitivity: "informational",
    capabilities: ["Confirm who you are through Google (subject identifier)"],
    summary: "Sign you in with your Google account",
    detail:
      "The openid scope alone performs sign-in only. It does not by itself grant access to your email, files or any Google service data.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "email",
    service: "Google Sign-In",
    category: "email_address",
    access: "read",
    sensitivity: "low",
    capabilities: ["See your email address", "See whether the address is verified"],
    summary: "See your email address",
    detail:
      "Returns the email address bound to your Google account. This is identity data, not mailbox access: the app cannot read your messages with this scope.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "profile",
    service: "Google Sign-In",
    category: "profile_information",
    access: "read",
    sensitivity: "low",
    capabilities: ["See your name", "See your profile photo"],
    summary: "See your basic profile (name and photo)",
    detail: "Returns your public profile name and avatar. No private data is included.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "https://www.googleapis.com/auth/userinfo.profile",
    service: "Google Sign-In",
    category: "profile_information",
    access: "read",
    sensitivity: "low",
    capabilities: ["See your name", "See your profile photo"],
    summary: "See your basic profile (name and photo)",
    detail: "Full-URL form of the profile scope. Returns name and photo only.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "https://www.googleapis.com/auth/userinfo.email",
    service: "Google Sign-In",
    category: "email_address",
    access: "read",
    sensitivity: "low",
    capabilities: ["See your email address"],
    summary: "See your email address",
    detail: "Full-URL form of the email scope. Identity data only - not mailbox access.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "offline_access",
    service: "Not a Google scope",
    category: "unknown",
    access: "read",
    sensitivity: "low",
    capabilities: ["(Other providers) Request refresh tokens"],
    summary: "Not a Google OAuth scope",
    detail:
      "offline_access is used by other identity providers. Google instead uses the access_type=offline authorization parameter to obtain refresh tokens. TwinTrace reports this as an unrecognized parameter, not as a Google permission.",
    docs: GOOGLE_DOCS.master
  }),

  // ---- Gmail ----------------------------------------------------------------
  S({
    id: "https://mail.google.com/",
    service: "Gmail",
    category: "email_content",
    access: "read_write",
    sensitivity: "critical",
    capabilities: [
      "Read all messages and attachments",
      "Send email as you",
      "Permanently delete messages and threads"
    ],
    summary: "Full control of your Gmail mailbox, including permanent deletion",
    detail:
      "The broadest Gmail permission. Covers reading, sending, and irreversible deletion of your entire mailbox. Legitimate for full mail clients; excessive for ordinary apps.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.readonly",
    service: "Gmail",
    category: "email_content",
    access: "read",
    sensitivity: "high",
    capabilities: ["Read every message body and attachment", "Read all mailbox metadata"],
    summary: "Read all your email (bodies and attachments)",
    detail:
      "Grants complete read access to your mailbox content, not just headers. One of the most sensitive read-only scopes Google offers.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.modify",
    service: "Gmail",
    category: "email_content",
    access: "read_write",
    sensitivity: "high",
    capabilities: [
      "Read messages and attachments",
      "Send email as you",
      "Create and change labels and filters",
      "Move or trash messages"
    ],
    summary: "Read and change nearly everything in your Gmail, including sending",
    detail:
      "Everything except immediate permanent deletion. Because it includes send capability and filter changes, misuse could hide its own traces.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.compose",
    service: "Gmail",
    category: "email_sending",
    access: "send",
    sensitivity: "high",
    capabilities: ["Create drafts", "Read drafts", "Send existing drafts"],
    summary: "Create, read and send drafts from your account",
    detail: "Drafts may already contain content you wrote; the app can read and send them.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.send",
    service: "Gmail",
    category: "email_sending",
    access: "send",
    sensitivity: "high",
    capabilities: ["Send email as you (no reading of your mailbox)"],
    summary: "Send email as you",
    detail:
      "Can send messages from your address but cannot read your mailbox. Commonly legitimate for transactional email features.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.insert",
    service: "Gmail",
    category: "email_content",
    access: "write",
    sensitivity: "medium",
    capabilities: ["Insert new messages into your mailbox"],
    summary: "Insert messages into your mailbox",
    detail: "Cannot read or send existing mail; can plant new messages (including into archives).",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.labels",
    service: "Gmail",
    category: "email_metadata",
    access: "write",
    sensitivity: "low",
    capabilities: ["Create, change and remove mailbox labels"],
    summary: "Manage your Gmail labels",
    detail: "Label organization only. No message content access.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.metadata",
    service: "Gmail",
    category: "email_metadata",
    access: "read",
    sensitivity: "medium",
    capabilities: [
      "Read message headers (from, to, subject, timestamps)",
      "See labels - not message bodies"
    ],
    summary: "See who emails you and when - not the message bodies",
    detail:
      "Headers and labels only. TwinTrace treats this as sensitive because senders, subjects and correspondence patterns are exposed, but it is NOT body content access.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.settings.basic",
    service: "Gmail",
    category: "account_settings",
    access: "manage",
    sensitivity: "medium",
    capabilities: ["Manage mail settings", "Create and change filters and auto-forwarding rules"],
    summary: "Manage your Gmail settings, including filters and forwarding",
    detail:
      "Forwarding filters can copy future mail to another address, so this scope deserves attention even though it cannot read existing mail directly.",
    docs: GOOGLE_DOCS.gmail
  }),
  S({
    id: "https://www.googleapis.com/auth/gmail.settings.sharing",
    service: "Gmail",
    category: "account_settings",
    access: "manage",
    sensitivity: "high",
    capabilities: ["Grant mailbox delegation", "Change sensitive sharing settings"],
    summary: "Change sensitive Gmail sharing settings (mailbox delegation)",
    detail:
      "Delegation lets other accounts operate your mailbox. Excessive for consumer apps.",
    docs: GOOGLE_DOCS.gmail
  }),

  // ---- Google Drive -----------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/drive",
    service: "Google Drive",
    category: "drive_content",
    access: "read_write",
    sensitivity: "high",
    capabilities: [
      "See, edit, create and delete all files in Drive",
      "Download file contents",
      "Change sharing permissions"
    ],
    summary: "Full control of every file in your Google Drive",
    detail:
      "Unrestricted access to all Drive content, including deleting files and re-sharing them. Excessive unless the product is a Drive client.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.readonly",
    service: "Google Drive",
    category: "drive_content",
    access: "read",
    sensitivity: "high",
    capabilities: ["See and download the contents of all your Drive files"],
    summary: "See and download all your Drive files",
    detail: "Read-only but complete: every document, spreadsheet, PDF and photo can be downloaded.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.file",
    service: "Google Drive",
    category: "drive_content",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["Access only files the app created or that you open with the app"],
    summary: "Access only files you open or create with this app",
    detail:
      "The recommended per-file Drive scope. TwinTrace treats it as moderate: new files the app creates are fully under its control.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.appdata",
    service: "Google Drive",
    category: "app_drive_folder",
    access: "read_write",
    sensitivity: "low",
    capabilities: ["Store app-internal data in a hidden Drive app folder"],
    summary: "Use a private app folder in your Drive",
    detail: "Hidden per-app storage. Cannot see your other files.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.metadata.readonly",
    service: "Google Drive",
    category: "drive_metadata",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See file and folder names, sizes and types", "Not file contents"],
    summary: "See the names and metadata of all Drive files (not contents)",
    detail:
      "File names alone can reveal a lot (contracts, resumes, photos), but bodies are not readable with this scope.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.photos.readonly",
    service: "Google Drive",
    category: "photos_media",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See photos stored in your Drive"],
    summary: "See photos in your Drive",
    detail: "Photos only, metadata and thumbnails included.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.scripts",
    service: "Google Drive",
    category: "cloud_infrastructure",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["Create and run Apps Script files in your Drive"],
    summary: "Create and execute scripts in your Drive",
    detail:
      "Executable automation attached to your account. Treat as powerful unless the product is a script editor.",
    docs: GOOGLE_DOCS.drive
  }),
  S({
    id: "https://www.googleapis.com/auth/drive.activity",
    service: "Google Drive",
    category: "drive_metadata",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See who changed, moved or shared your Drive files and when"],
    summary: "See activity history of your Drive files",
    detail: "Exposes collaboration patterns and file history.",
    docs: GOOGLE_DOCS.drive
  }),

  // ---- Calendar ----------------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/calendar",
    service: "Google Calendar",
    category: "calendar_information",
    access: "read_write",
    sensitivity: "high",
    capabilities: [
      "See all calendar events incl. attendees, locations and descriptions",
      "Create and delete events",
      "Send invitations from your account",
      "Change calendar sharing"
    ],
    summary: "Full control of your calendars",
    detail:
      "Event data reveals schedules and relationships. Includes invitation sending on your behalf.",
    docs: GOOGLE_DOCS.calendar
  }),
  S({
    id: "https://www.googleapis.com/auth/calendar.readonly",
    service: "Google Calendar",
    category: "calendar_information",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See all events, attendees, locations and descriptions"],
    summary: "View all your calendars and events",
    detail: "Read-only view of schedules; still exposes your routines and contacts.",
    docs: GOOGLE_DOCS.calendar
  }),
  S({
    id: "https://www.googleapis.com/auth/calendar.events",
    service: "Google Calendar",
    category: "calendar_information",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["See and change events", "Create events and invitations"],
    summary: "See and edit calendar events",
    detail: "Event-level access without calendar-level sharing controls.",
    docs: GOOGLE_DOCS.calendar
  }),
  S({
    id: "https://www.googleapis.com/auth/calendar.events.readonly",
    service: "Google Calendar",
    category: "calendar_information",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See events on all calendars you can view"],
    summary: "View calendar events",
    detail: "Read-only event access.",
    docs: GOOGLE_DOCS.calendar
  }),
  S({
    id: "https://www.googleapis.com/auth/calendar.settings.readonly",
    service: "Google Calendar",
    category: "calendar_information",
    access: "read",
    sensitivity: "low",
    capabilities: ["See calendar settings like timezone"],
    summary: "View your calendar settings",
    detail: "Minimal metadata about calendar configuration.",
    docs: GOOGLE_DOCS.calendar
  }),

  // ---- Contacts ----------------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/contacts",
    service: "Google Contacts",
    category: "contact_information",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["See, edit and download all contacts", "Delete contacts"],
    summary: "Full control of your contacts",
    detail: "Your complete social graph, editable and downloadable.",
    docs: GOOGLE_DOCS.people
  }),
  S({
    id: "https://www.googleapis.com/auth/contacts.readonly",
    service: "Google Contacts",
    category: "contact_information",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See and download all saved contacts"],
    summary: "View all your contacts",
    detail: "Names, emails, phone numbers of everyone you know.",
    docs: GOOGLE_DOCS.people
  }),
  S({
    id: "https://www.googleapis.com/auth/contacts.other.readonly",
    service: "Google Contacts",
    category: "contact_information",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See 'other contacts' - people you have interacted with outside saved contacts"],
    summary: "View people you have interacted with (directory interactions)",
    detail: "Reveals who you communicate with even if not saved as a contact.",
    docs: GOOGLE_DOCS.people
  }),
  S({
    id: "https://www.googleapis.com/auth/directory.readonly",
    service: "Google Contacts",
    category: "contact_information",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See your organization's directory (workplace/school)"],
    summary: "View your organization's user directory",
    detail: "Workspace domain directory access.",
    docs: GOOGLE_DOCS.people
  }),

  // ---- Photos ------------------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/photoslibrary",
    service: "Google Photos",
    category: "photos_media",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["See, upload and edit all library items", "Manage albums and sharing"],
    summary: "Full access to your Google Photos library",
    detail: "Private media access. Excessive unless the product is a Photos client.",
    docs: GOOGLE_DOCS.photos
  }),
  S({
    id: "https://www.googleapis.com/auth/photoslibrary.readonly",
    service: "Google Photos",
    category: "photos_media",
    access: "read",
    sensitivity: "high",
    capabilities: ["See all photos and videos in your library"],
    summary: "View your entire Google Photos library",
    detail: "Read-only but includes private media content.",
    docs: GOOGLE_DOCS.photos
  }),
  S({
    id: "https://www.googleapis.com/auth/photoslibrary.appendonly",
    service: "Google Photos",
    category: "photos_media",
    access: "write",
    sensitivity: "medium",
    capabilities: ["Add photos to your library", "Cannot read existing media"],
    summary: "Upload photos to your library only",
    detail: "Add-only media access.",
    docs: GOOGLE_DOCS.photos
  }),
  S({
    id: "https://www.googleapis.com/auth/photoslibrary.sharing",
    service: "Google Photos",
    category: "photos_media",
    access: "manage",
    sensitivity: "medium",
    capabilities: ["Create and manage shared albums", "Join or leave shared albums"],
    summary: "Manage shared Google Photos albums",
    detail: "Controls sharing relationships of media.",
    docs: GOOGLE_DOCS.photos
  }),

  // ---- Workspace documents -----------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/documents",
    service: "Google Docs",
    category: "documents_sheets",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["Create and edit Google Docs", "Read documents the app can reach"],
    summary: "Create and edit Google Docs",
    detail:
      "Content access for documents; typically paired with drive.file so only files you open are reachable.",
    docs: GOOGLE_DOCS.docsApi
  }),
  S({
    id: "https://www.googleapis.com/auth/documents.readonly",
    service: "Google Docs",
    category: "documents_sheets",
    access: "read",
    sensitivity: "medium",
    capabilities: ["Read Google Docs content"],
    summary: "View Google Docs",
    detail: "Read-only document content.",
    docs: GOOGLE_DOCS.docsApi
  }),
  S({
    id: "https://www.googleapis.com/auth/spreadsheets",
    service: "Google Sheets",
    category: "documents_sheets",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["Create and edit Google Sheets", "Read sheet contents"],
    summary: "Create and edit Google Sheets",
    detail: "Spreadsheet content access; commonly used for reporting integrations.",
    docs: GOOGLE_DOCS.sheets
  }),
  S({
    id: "https://www.googleapis.com/auth/spreadsheets.readonly",
    service: "Google Sheets",
    category: "documents_sheets",
    access: "read",
    sensitivity: "medium",
    capabilities: ["Read Google Sheets contents"],
    summary: "View Google Sheets",
    detail: "Read-only spreadsheet access.",
    docs: GOOGLE_DOCS.sheets
  }),
  S({
    id: "https://www.googleapis.com/auth/forms",
    service: "Google Forms",
    category: "documents_sheets",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["Create and edit forms", "Read form responses"],
    summary: "Create and manage Google Forms",
    detail: "Form responses can include personal data submitted by respondents.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "https://www.googleapis.com/auth/forms.body",
    service: "Google Forms",
    category: "documents_sheets",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["Create and edit form content", "Read responses"],
    summary: "Manage Google Forms content",
    detail: "Full form and response access.",
    docs: GOOGLE_DOCS.master
  }),

  // ---- Tasks -------------------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/tasks",
    service: "Google Tasks",
    category: "tasks",
    access: "read_write",
    sensitivity: "medium",
    capabilities: ["See, create, complete and delete your task lists"],
    summary: "Manage your Google Tasks",
    detail: "Task contents can include personal notes and plans.",
    docs: GOOGLE_DOCS.tasks
  }),
  S({
    id: "https://www.googleapis.com/auth/tasks.readonly",
    service: "Google Tasks",
    category: "tasks",
    access: "read",
    sensitivity: "low",
    capabilities: ["View your task lists"],
    summary: "View your Google Tasks",
    detail: "Read-only task access.",
    docs: GOOGLE_DOCS.tasks
  }),

  // ---- Meet --------------------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/meet.space.readonly",
    service: "Google Meet",
    category: "meetings",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See metadata of all your meeting spaces"],
    summary: "View your Google Meet meeting spaces",
    detail: "Meeting codes and space metadata - not audio/video content.",
    docs: GOOGLE_DOCS.meet
  }),
  S({
    id: "https://www.googleapis.com/auth/meet.space.created",
    service: "Google Meet",
    category: "meetings",
    access: "read_write",
    sensitivity: "low",
    capabilities: ["Create and manage meetings the app created"],
    summary: "Manage meetings this app creates",
    detail: "Scoped to spaces the application itself created.",
    docs: GOOGLE_DOCS.meet
  }),

  // ---- YouTube -----------------------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/youtube.readonly",
    service: "YouTube",
    category: "video_content",
    access: "read",
    sensitivity: "medium",
    capabilities: ["See your channel, playlists, subscriptions and activity"],
    summary: "View your YouTube account",
    detail: "Viewing history and subscriptions are private data.",
    docs: GOOGLE_DOCS.youtube
  }),
  S({
    id: "https://www.googleapis.com/auth/youtube",
    service: "YouTube",
    category: "video_content",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["Manage your channel, videos, playlists and comments"],
    summary: "Manage your YouTube channel",
    detail: "Can upload, edit and delete channel content.",
    docs: GOOGLE_DOCS.youtube
  }),
  S({
    id: "https://www.googleapis.com/auth/youtube.upload",
    service: "YouTube",
    category: "video_content",
    access: "write",
    sensitivity: "high",
    capabilities: ["Upload videos to your channel"],
    summary: "Upload videos to your channel",
    detail: "Publishing under your name.",
    docs: GOOGLE_DOCS.youtube
  }),

  // ---- Cloud / administrative --------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/cloud-platform",
    service: "Google Cloud",
    category: "cloud_infrastructure",
    access: "admin",
    sensitivity: "high",
    capabilities: [
      "View and manage data across all Google Cloud services in your projects",
      "Includes storage buckets, databases and secrets you can reach"
    ],
    summary: "Full access across Google Cloud services",
    detail:
      "The broadest cloud scope. Should only appear for infrastructure tooling; it inherits the sensitivity of everything your projects contain.",
    docs: GOOGLE_DOCS.cloudPlatform
  }),
  S({
    id: "https://www.googleapis.com/auth/cloud-platform.read-only",
    service: "Google Cloud",
    category: "cloud_infrastructure",
    access: "read",
    sensitivity: "high",
    capabilities: ["View data across all Google Cloud services"],
    summary: "View data across all Google Cloud services",
    detail: "Read-only, but across everything your projects contain.",
    docs: GOOGLE_DOCS.cloudPlatform
  }),
  S({
    id: "https://www.googleapis.com/auth/bigquery",
    service: "Google Cloud (BigQuery)",
    category: "cloud_infrastructure",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["Query and manage BigQuery datasets"],
    summary: "Access your BigQuery data",
    detail: "Analytical datasets often contain large volumes of personal or business data.",
    docs: GOOGLE_DOCS.bigquery
  }),
  S({
    id: "https://www.googleapis.com/auth/admin.directory.user.readonly",
    service: "Google Workspace Admin",
    category: "administrative",
    access: "admin",
    sensitivity: "high",
    capabilities: ["See your organization's user accounts"],
    summary: "View organization user directory (admin SDK)",
    detail:
      "Administrative scope for Workspace organizations. Ordinary consumer apps should never request it.",
    docs: GOOGLE_DOCS.adminSdk
  }),
  S({
    id: "https://www.googleapis.com/auth/admin.directory.user",
    service: "Google Workspace Admin",
    category: "administrative",
    access: "admin",
    sensitivity: "critical",
    capabilities: ["Create, change and delete organization user accounts"],
    summary: "Manage organization user accounts (admin SDK)",
    detail:
      "Full administrative control over people in a Workspace domain. A serious red flag in consumer-facing authorization requests.",
    docs: GOOGLE_DOCS.adminSdk
  }),
  S({
    id: "https://www.googleapis.com/auth/admin.directory.group.readonly",
    service: "Google Workspace Admin",
    category: "administrative",
    access: "admin",
    sensitivity: "high",
    capabilities: ["See your organization's groups and members"],
    summary: "View organization groups (admin SDK)",
    detail: "Organizational structure and membership data.",
    docs: GOOGLE_DOCS.adminSdk
  }),
  S({
    id: "https://www.googleapis.com/auth/admin.reports.audit.readonly",
    service: "Google Workspace Admin",
    category: "administrative",
    access: "read",
    sensitivity: "high",
    capabilities: ["Read organization audit and activity reports"],
    summary: "View organization audit reports (admin SDK)",
    detail: "Organization-wide activity logs.",
    docs: GOOGLE_DOCS.adminSdk
  }),

  // ---- Financial / business ----------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/adsense.readonly",
    service: "AdSense",
    category: "financial",
    access: "read",
    sensitivity: "high",
    capabilities: ["Read AdSense earnings and ad performance data"],
    summary: "View your AdSense revenue data",
    detail: "Financial records.",
    docs: GOOGLE_DOCS.adsense
  }),
  S({
    id: "https://www.googleapis.com/auth/androidpublisher",
    service: "Google Play",
    category: "financial",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["Manage Play Store releases and in-app purchase records"],
    summary: "Manage Google Play publishing",
    detail: "Publishing and monetization control for app developers.",
    docs: GOOGLE_DOCS.play
  }),

  // ---- Analytics / webmaster ---------------------------------------------------
  S({
    id: "https://www.googleapis.com/auth/analytics.readonly",
    service: "Google Analytics",
    category: "analytics_data",
    access: "read",
    sensitivity: "medium",
    capabilities: ["Read Google Analytics reporting data"],
    summary: "View your Google Analytics data",
    detail: "Website traffic analytics.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "https://www.googleapis.com/auth/analytics",
    service: "Google Analytics",
    category: "analytics_data",
    access: "read_write",
    sensitivity: "high",
    capabilities: ["Manage Google Analytics properties and data"],
    summary: "Manage your Google Analytics properties",
    detail: "Configuration changes plus data access.",
    docs: GOOGLE_DOCS.master
  }),
  S({
    id: "https://www.googleapis.com/auth/webmasters.readonly",
    service: "Google Search Console",
    category: "site_data",
    access: "read",
    sensitivity: "medium",
    capabilities: ["Read Search Console data for your verified sites"],
    summary: "View your Search Console data",
    detail: "Search performance data for websites you own.",
    docs: GOOGLE_DOCS.master
  })
];

export const SCOPE_CATALOGUE = __CATALOGUE__;

const CATALOGUE_BY_ID = new Map(SCOPE_CATALOGUE.map((entry) => [entry.id, entry]));

export function findScope(id) {
  return CATALOGUE_BY_ID.get(id) ?? null;
}

/** Classify a single scope string into catalogue data (or an unknown marker). */
export function classifyScope(id) {
  const entry = CATALOGUE_BY_ID.get(id);
  if (entry) {
    return { id, known: true, ...entry };
  }
  return {
    id,
    known: false,
    service: "Unknown",
    category: "unknown",
    access: "unknown",
    sensitivity: "medium",
    capabilities: [],
    summary: "Unrecognized scope",
    detail:
      "This scope is not in the TwinTrace catalogue. TwinTrace does not guess what an unknown scope permits - treat it as unverified until checked against Google's scope documentation.",
    docs: GOOGLE_DOCS.master
  };
}

/** Split a raw "scope" parameter value into unique scope ids. */
export function splitScopes(raw) {
  if (typeof raw !== "string") return [];
  return [...new Set(raw.trim().split(/[\s+]+/).filter(Boolean))];
}
