import { Link } from "react-router-dom";

export default function Landing() {
  return (
    <div>
      <div className="landing-nav-wrap">
        <nav className="landing-nav">
          <Link to="/" className="brand">
            <img src="/twintrace-logo.png" alt="TwinTrace" style={{ width: "auto", height: 38, borderRadius: 0 }} />
          </Link>
          <div className="links">
            <Link to="/login" className="btn btn-soft btn-sm">Sign in</Link>
            <Link to="/register" className="btn btn-primary btn-sm">Get started</Link>
          </div>
        </nav>
      </div>

      <section className="hero">
        <div className="eyebrow">Google OAuth permission intelligence</div>
        <h1>Know what applications can access. Understand what you <span className="hand-accent">share.</span></h1>
        <p className="sub">
          TwinTrace explains what a website's Google sign-in really asks for - before you approve it.
          Paste an authorization URL and see every requested permission in plain language, with an
          evidence-based risk assessment computed locally on your device.
        </p>
        <div className="cta">
          <Link to="/register" className="btn btn-primary btn-lg">Create a free account</Link>
          <Link to="/login" className="btn btn-lg">Sign in</Link>
        </div>
        <img
          src="/hero-security.png"
          alt=""
          aria-hidden="true"
          className="hero-art"
          width="1344"
          height="768"
        />
      </section>

      <section className="landing-section">
        <h2>Inspect OAuth requests before you approve them</h2>
        <p className="section-lead">
          An authorization URL is the page that says "TwinTrace wants to access your Google
          account". Most people click through it. TwinTrace reads that URL - locally, without
          opening it - and shows you exactly what is being requested.
        </p>
        <div className="grid grid-3">
          <div className="feature-card">
            <h3>Every permission, explained</h3>
            <p>
              A catalogue built on Google's official OAuth documentation translates scopes like
              <code> gmail.readonly </code> into plain language: what the app could see, change,
              send, or delete.
            </p>
          </div>
          <div className="feature-card">
            <h3>Sign-in is not access</h3>
            <p>
              Basic "Sign in with Google" only shares your name and email. TwinTrace distinguishes
              identity requests from apps that receive real Google data - so you know which is which.
            </p>
          </div>
          <div className="feature-card">
            <h3>Explainable risk, honestly sourced</h3>
            <p>
              Findings separate <b>verified</b> facts (parameters actually present) from{" "}
              <b>inferred</b> conclusions (what is missing or combined). No invented scores, ever.
            </p>
          </div>
        </div>
      </section>

      <section className="landing-section">
        <h2>Privacy and safety by design</h2>
        <div className="grid grid-2">
          <div className="feature-card">
            <h3>Local analysis only</h3>
            <p>
              The scanner never opens, follows, or shares the URL you paste. Everything is parsed on
              your device - and callback URLs containing authorization codes or tokens are detected
              and stripped, never stored.
            </p>
          </div>
          <div className="feature-card">
            <h3>Minimal permissions for TwinTrace itself</h3>
            <p>
              TwinTrace never asks for Gmail, Drive, or inbox access - not even to audit your
              permissions. It never collects Google passwords or browser cookies, and you can delete
              your account and data at any time.
            </p>
          </div>
        </div>
      </section>

      <section className="landing-section">
        <h2>Premium: protection while you browse</h2>
        <p className="section-lead">
          The website is free. TwinTrace Premium adds a browser extension that inspects Google
          authorization requests as you encounter them, explains the requested permissions before
          you approve, and - in protection mode - enforces blocking against domains you mark.
          A warning is a warning; only verified enforcement is ever reported as a block.
        </p>
        <div className="cta">
          <Link to="/register" className="btn btn-primary btn-lg">Start free</Link>
        </div>
      </section>

      <footer className="landing-footer">
        <span>TwinTrace: because what happens to your data should never be a secret.</span>
        <span>Defensive security and privacy education use only.</span>
      </footer>
    </div>
  );
}
