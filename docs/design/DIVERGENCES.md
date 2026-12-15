# Divergences between the design documents and the code

- **Piko `upstream.tenants` (K-1, 2026-12-15).** The PDFs in this folder, if they show the Piko server configuration with `upstream.auth`, describe a form that the pinned Piko (`5582231`) refuses once the agent sends `x-piko-tenant-id`. The configuration that works is `upstream.tenants: [{id: piko-jwt, auth: {issuer, audience, jwks}}]`. The PDFs were not regenerated and not checked line by line: `Piko-JWKS-Architecture-and-Security-Design.pdf` and `Piko-Edge-Configuration-Guide.pdf`.
