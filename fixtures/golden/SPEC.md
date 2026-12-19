# Golden fixture: specification

The golden app is the **specification of authz-snapshot**. It packs the hard cases into one small Spring Boot app.
`expected/authz-snapshot.md` and `expected/findings.txt` were written by hand from this spec, before any analysis code
existed. The library is correct when it produces exactly those files, on Spring Boot 3.5 (Security 6.5) and 4.x
(Security 7.x).

Expected files change only with a written justification in the commit message: either a mistake in this spec, proved
by the oracle, or an explicit design decision. Never change them just to make the analysis pass.

## The app

Package `es.gubia.authzsnapshot.golden`. Every controller method body throws
`IllegalStateException("controller body executed")`: analysis and oracle must never run business code.

### Security configuration

- `@EnableWebSecurity`, `@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)`.
- `RoleHierarchy` bean: `ROLE_ADMIN > ROLE_TEACHER > ROLE_STUDENT`, built with
  `RoleHierarchyImpl.withDefaultRolePrefix().role("ADMIN").implies("TEACHER").role("TEACHER").implies("STUDENT").build()`.
- `WebSecurityCustomizer`: `web.ignoring().requestMatchers("/ignored/**")`. This becomes chain **c1**, because ignored
  chains go first.
- Chain **c2** (`@Order(1)`): `securityMatcher("/admin/**")`. Rule 1: `anyRequest().hasRole("ADMIN")`.
- Chain **c3** (`@Order(2)`, default). Rules in this exact order:
  1. `requestMatchers("/public/**").permitAll()`
  2. `requestMatchers("/actuator/health/**").permitAll()`
  3. `requestMatchers("/actuator/beans").authenticated()`
  4. `requestMatchers("/actuator/**").hasRole("ADMIN")`
  5. `requestMatchers(HttpMethod.GET, "/api/items/**").authenticated()`
  6. `requestMatchers("/api/items/**").permitAll()`: writes rely on method security.
  7. `requestMatchers("/api/reports/**").access(new WebExpressionAuthorizationManager("hasAuthority('SCOPE_reports')"))`
  8. `requestMatchers("/api/typo/**").hasRole("ADMIN")`: **dead rule**; the controller is `/api/typos`.
  9. `anyRequest().authenticated()`

  CSRF disabled, stateless sessions, HTTP Basic. A custom `RequestIdFilter extends OncePerRequestFilter` is added with
  `addFilterBefore(..., AuthorizationFilter.class)`; it only sets a response header.
- `itemSecurity` bean with `boolean isOwner(Long id, Authentication authentication)`.

### Endpoints

| Controller | Mapping | Security annotation |
|---|---|---|
| `PublicController` | `GET /public/hello`, `POST /public/feedback` | none |
| `AdminController` | `GET /admin/stats` | none |
| `IgnoredController` | `GET /ignored/ping` | none |
| `ItemController` (`/api/items`) | `GET ""` list | none |
| | `POST ""` create | `@PreAuthorize("hasRole('TEACHER')")` |
| | `GET /stats` | `@IsAdmin`, a meta-annotation carrying `@PreAuthorize("hasRole('ADMIN')")` |
| | `GET /{id}` get | none |
| | `PUT /{id}` update | `@PreAuthorize("hasAnyRole('TEACHER','ADMIN')")` |
| | `DELETE /{id}` delete | `@PreAuthorize("hasRole('ADMIN') or @itemSecurity.isOwner(#id, authentication)")` |
| | `GET /{id}/audit` | `@RolesAllowed("ADMIN")` |
| | `GET /{id}/draft` | `@PostAuthorize("returnObject.owner == authentication.name")` |
| | `GET /{id}/progress` | `@PreAuthorize("hasRole('STUDENT')")` |
| | `PATCH /{id}/publish` | `@Secured("ROLE_ADMIN")` |
| `ReportController implements ReportsApi` | `GET /api/reports/summary` | on the **interface** method: `@PreAuthorize("hasAuthority('SCOPE_reports')")` |
| `TeacherToolsController` (`/api/tools`), class-level `@PreAuthorize("hasRole('TEACHER')")` | `GET /grader` | inherits the class annotation |
| | `GET /open` | method-level `@PreAuthorize("isAuthenticated()")`, which wins over the class |
| `TypoController` | `GET /api/typos` | none |

Actuator: `management.endpoints.web.exposure.include=health,beans`, default base path `/actuator`.

## Conventions this fixture fixes (M3 implements them)

- **Subjects:** `anon`, `auth`, then every authority found in HTTP rules, in SpEL literals, and in `@Secured` /
  `@RolesAllowed` (with the role prefix applied). `ROLE_STUDENT` is discovered only through `hasRole('STUDENT')`:
  role hierarchies cannot be enumerated.
- **Excluded by default:** `BasicErrorController` (`/error`), static resources, and implicit `HEAD`/`OPTIONS`. Only
  declared methods get rows.
- **Handler labels:** `SimpleClassName#method` for MVC handlers. Actuator uses `actuator:<endpointId>`, and the
  discovery page uses `actuator:links`.
- **Why column:** `http <chain> <matcher> <rule>` followed by ` · <method rule>` when method security applies, for
  example `http c3 GET /api/items/** authenticated` or `http c3 any request authenticated`.
  - Chains are numbered `c1..cn` in `FilterChainProxy` order. A rule is named by its matcher, not by its position, so
    inserting a rule changes no other row. Rules are numbered 1-based in their
    `RequestMatcherDelegatingAuthorizationManager` mappings (one entry per pattern), and the number appears only when
    two rules of the same chain share a matcher: `http c3#6 /api/items/** permitAll`.
  - HTTP rules render as `permitAll`, `denyAll`, `authenticated`, `hasAnyAuthority(A, B)` (authorities sorted, prefix
    applied), `expr(<expression>)` or `custom(<SimpleClassName>)`.
  - A chain with no filters renders as `http c<n> no filters (web.ignoring)`.
  - Method rules render as `@PreAuthorize(<expr>)`, `@PostAuthorize(<expr>)`, `@Secured(<values joined by ", ">)` and
    `@RolesAllowed(<values as written>)`. Expressions are written as declared, with whitespace normalized.
  - A suffix gives where the annotation came from: ` via @<MetaAnnotation>`, ` on class` or ` on interface <Name>`.
- **`@PostAuthorize`** is always `?` for subjects that the HTTP layer lets through.
- **AZ001** ignores endpoints allowed only to *trusted* authorities (config `trustedAuthorities`, default
  `ROLE_ADMIN`). That is why `PATCH /{id}/publish` is not reported.
- **AZ003** applies to writes where the HTTP layer allows every subject and method security decides.
- **AZ005** has no endpoint. Its target is the rule's matcher (`/api/typo/**`), not its position, so that inserting a rule
  does not change the baseline keys of other rules. Only rules sharing a matcher add `(c<n>)`, then `(c<n>#<rule>)`. The
  message names the rule as the Why column does (`c3 /api/typo/**`). **Model change needed:** `Finding` must carry
  a `target` for findings that have no endpoint. Otherwise two dead rules share the baseline key `AZ005`.

## The oracle

Every `✓` and `✗` in `expected/authz-snapshot.md` is checked against the real app with MockMvc and the sentinel advice
from the M1 spikes (HTTP 299 = allowed, 401/403 = denied, controller bodies never run).

Each subject is a request with exactly that authority, or with none for `auth`, and anonymous for `anon`. Path variables
and a trailing `/**` are sampled as `1`. Actuator endpoints are not controllers, so for them "allowed" means the real
endpoint answered: 200, or 404 for `/actuator/health/**` sampled with an unknown component.

`?` cells are not asserted, because their truth depends on arguments. `/actuator/**` rows are asserted like any other
row. `/ignored/ping` has no security, so the sentinel answers 299 even for `anon`.

If the oracle disagrees with a hand-written cell, **the spec is wrong or Spring behaves unexpectedly**. Report it with
evidence; never adjust the cell silently.

## Planned companion fixtures (M3)

- **`golden-no-method-security`:** `@PreAuthorize` present without `@EnableMethodSecurity`, which must trigger AZ004.
- **`golden-servlet-path`:** `spring.mvc.servlet.path=/app`.
