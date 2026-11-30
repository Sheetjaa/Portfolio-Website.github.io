# Joseph Sheetz — engineering portfolio

A dependency-free static portfolio hosted on GitHub Pages. The site is plain HTML, CSS, and local images; no client-side JavaScript, analytics, third-party fonts, contact forms, or runtime packages are required.

## Local development

```sh
python3 scripts/check_site.py
python3 -m http.server 8000
```

Open http://localhost:8000. Update the homepage, résumé page and project case studies as needed. Keep the downloadable résumé PDF consistent with the HTML content. The project diagrams are conceptual illustrations, not actual employer schematics.

## Deployment and security

The GitHub Actions workflow validates pull requests and deploys only the public HTML, PDFs and assets from `main`. Action revisions are pinned to commit SHAs; Dependabot is retained for updates. Deployment permissions are scoped to the deploy job. The site uses a restrictive meta Content Security Policy and no-referrer policy. Direct professional social links replace the previous third-party form.

GitHub Pages controls server-level security headers (including HSTS and frame-ancestors). A meta CSP cannot set frame-ancestors. Review Settings → Pages and ensure HTTPS is enforced, and enable branch protection and account two-factor authentication as appropriate. Security controls reduce risk but are not a security guarantee.

The current public résumé PDF omits the phone number and personal email address; it includes professional profile links. Confirm that it and any employer-related material are approved for public distribution before merging. Removing information in a future commit does not remove it from Git history.
