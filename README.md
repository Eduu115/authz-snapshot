# authz-snapshot

**Who can call what, reviewed in every pull request.** authz-snapshot is a JUnit extension for Spring Security
Servlet/MVC applications. It computes which subject can call each endpoint: anonymous, any authenticated user, and each
role. It stores that matrix as a Markdown file in git. When a change alters access, the diff shows it in code review and
the build fails until someone accepts it.

> Status: release candidate `0.1.0-RC2` is on Maven Central. See [Install](#install).

| Method | Path | Handler | anon | auth | ROLE_ADMIN | ROLE_TEACHER | Why |
|---|---|---|:-:|:-:|:-:|:-:|---|
| GET | `/api/items/{id}` | `ItemController#get` | ✗ | ✓ | ✓ | ✓ | `http c3 GET /api/items/** authenticated` |
| PUT | `/api/items/{id}` | `ItemController#update` | ✗ | ✗ | ✓ | ✓ | `http c3 /api/items/** permitAll · @PreAuthorize(hasAnyRole('TEACHER','ADMIN'))` |
| DELETE | `/api/items/{id}` | `ItemController#delete` | ? | ? | ✓ | ? | `http c3 /api/items/** permitAll · @PreAuthorize(hasRole('ADMIN') or @itemSecurity.isOwner(#id, authentication))` |

Legend: ✓ allowed · ✗ denied · ? depends on arguments or identity · ! needs review

## Why

Access rules in Spring Security are spread across `authorizeHttpRequests`, several filter chains, `@PreAuthorize`,
`@Secured`, `@RolesAllowed`, role hierarchies and SpEL. A one-line change in any of them can open an endpoint, and
nothing in the diff says so. authz-snapshot turns the effective result into one reviewable file. It also flags the
patterns that usually hide a bug, such as a write on `/{id}` that only checks a role (possible BOLA).

## How it decides, and why you can trust it

- **Spring decides.** Every ✓ and ✗ comes from the real `AuthorizationManager`s and method interceptors of your context,
  called with a synthetic request and a synthetic user. Role hierarchies, the `ROLE_` prefix, rule order and the exact
  matchers are Spring's own. No controller, service or filter body ever runs. The one exception is a property read
  inside a security expression, such as `hasRole(@roles.ADMIN)`: the field or getter is read from your context, as
  Spring itself would read it, to find the role and to let Spring decide. Methods with arguments are never called.
- **We only explain.** The rules are also read (white box) to write the *Why* column. When our reading and Spring's
  answer disagree, the cell is `!` and the problem is reported. A ✓ or ✗ is never guessed.
- **Three-valued logic.** `hasRole('ADMIN') or #id == principal.id` is ✓ for ADMIN and `?` for everyone else. Without
  this, a naive evaluation with null arguments would print a false ✗.
- **Beans are not trusted blindly.** If a bean read by a security expression is missing, `null` or a Mockito mock (for
  example one created by a test slice), its cells are `!` and a warning names the bean, instead of a ✓ or ✗ decided with
  a value your application would never have. Warnings are printed once per analysis to the console, as
  `[authz-snapshot] WARNING: ...`, and listed in `authz-report.json`.
- It is tested against hand-written expected snapshots ("golden" apps), and every cell is checked against real MockMvc
  requests. This runs on Spring Boot 3.5 and 4.0, and on Spring Security 6.5, 7.0 and 7.2 with Java 17 and 25.

## Quick start

In a Spring Boot service, with no database, broker or cache running and no hand-written mocks:

```java
import es.gubia.authzsnapshot.junit.AuthzReport;
import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
import org.junit.jupiter.api.Test;

@AuthzSnapshotTest
class AccessControlTest {
    @Test
    void accessMatrixIsReviewed(AuthzReport report) {
        report.assertMatchesSnapshot();
        report.assertNoWarnings();
    }
}
```

`@AuthzSnapshotTest` starts a slice with your controllers, your security configuration and method security. Components
that a `@PreAuthorize` reads, such as `roles` in `hasRole(@roles.ADMIN)`, come along too. It switches off
infrastructure auto-configuration (JDBC, JPA, Kafka, Redis, caches...) and turns every missing dependency into a
Mockito mock. It never replaces a bean that exists, and `@ConfigurationProperties` types are bound for real with their
defaults.

If you already have a test that starts the context (`@SpringBootTest`, or `@WebMvcTest` with the security configuration
imported), use `@AuthzSnapshot` on it instead:

```java
import es.gubia.authzsnapshot.junit.AuthzReport;
import es.gubia.authzsnapshot.junit.AuthzSnapshot;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
@AuthzSnapshot
class AccessControlTest {
    @Test
    void accessMatrixIsReviewed(AuthzReport report) {
        report.assertMatchesSnapshot();
    }
}
```

## The snapshot flow

| Situation | Result |
|---|---|
| Local run, no `authz-snapshot.md` yet | The file is created, the test passes with a warning. Review and commit it. |
| The matrix changed | The test fails with a readable diff. The new snapshot is written next to the old one as `authz-snapshot.new.md`. |
| You accept the change | Run the tests with `-Dauthz.update=true` and commit the file. |
| CI (`CI=true`), snapshot missing or different | The test fails. Nothing is created or rewritten. |
| Only formatting changed (new tool version) | The test passes: models are compared, not text. A reworded Why column is still a difference: it fails once as an explanation-only change. |

The *Why* column names each HTTP rule by its filter chain and matcher (`http c3 /api/items/** permitAll`), not by its
position, so inserting a rule changes only the rows whose access it changes. The rule number is added only when two
rules of one chain share a matcher (`http c3#6 /api/items/** permitAll`).

`-Dauthz.ci=true|false` overrides the `CI` environment variable. Add `*.new.md` to `.gitignore`, or upload it as a CI
artifact.

## Findings

| Id | Severity | What it detects |
|---|---|---|
| AZ001 | warning | A write on a path with `{id}`, allowed to a role by a rule that never looks at arguments or identity: **possible BOLA**. Trusted roles (default `ROLE_ADMIN`) are not reported. |
| AZ002 | error | A write (POST, PUT, PATCH, DELETE) allowed to anonymous callers. |
| AZ003 | info | The HTTP layer allows a write to everyone, and only an annotation protects it: no defense in depth. |
| AZ004 | error | Security annotations are present, but method security is not enabled, so Spring ignores them. |
| AZ005 | warning, info | An HTTP rule that decides no endpoint, usually a typo (`/api/challenge/**` against `/api/challenges/**`). A dead rule that restricts access is a warning: the endpoints it meant to protect fall through to a later rule, maybe a more permissive one. A dead `permitAll` rule is info: a wrong matcher fails closed, and static files, the SPA and paths served by filters are not endpoints, so rules for them always look dead. |
| AZ006 | error | A sensitive actuator endpoint (`env`, `heapdump`, `beans`, `configprops`, `loggers`...) open to anonymous or any authenticated user. |
| AZ007 | warning | An endpoint with no security filter chain (`web.ignoring()` or no chain matches). |

`report.assertNoWarnings()` fails on warning and error findings; `report.assertNoErrors()` fails on errors only. For
other levels, `report.assertNoFindings(Severity.INFO)` (`es.gubia.authzsnapshot.core.model.Severity`) fails on findings
at that level or above. Accept an intended finding in `authz-baseline.json`, with a mandatory justification. The failure message prints the entry to paste:

```json
{
  "formatVersion": 1,
  "accepted": [
    { "finding": "AZ002 POST /api/auth/register", "justification": "Public sign-up, rate limited." }
  ]
}
```

Every run also writes `target/authz-report.json` (matrix, findings and warnings, for tools) and `target/authz.sarif`.
Upload the SARIF file to GitHub code scanning and findings appear on the controller line in the pull request:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: target/authz.sarif
```

File formats: [snapshot](docs/snapshot-format.md), [baseline](docs/baseline-format.md) and
[reports](docs/report-format.md). Format 1 is frozen from 0.1.0: every later 0.x/1.x version reads files written by
0.1.0.

## Configuration

Set these as attributes of `@AuthzSnapshot` / `@AuthzSnapshotTest`, or in `authz-snapshot.properties` at the root of
the test classpath. Attributes win over the file.

| Attribute | Property | Default |
|---|---|---|
| `snapshot` | `authz.snapshot` | `authz-snapshot.md` |
| `title` | `authz.title` | `spring.application.name` |
| `extraAuthorities` | `authz.extraAuthorities` | none (add roles that only exist through a role hierarchy) |
| `excludePaths` | `authz.excludePaths` | none (Ant patterns, e.g. `/actuator/**`) |
| `baseline` | `authz.baseline` | `authz-baseline.json` |
| `trustedAuthorities` | `authz.trustedAuthorities` | `ROLE_ADMIN` |
| `reportDir` | `authz.reportDir` | `target` (use `build` with Gradle) |

Only on `@AuthzSnapshotTest`:

| Attribute | Default | Use |
|---|---|---|
| `automock` | `true` | `false` makes missing beans fail with Spring's own message. |
| `noMock` | none | Types that must never be mocked. |
| `scan` | `SECURITY` | `ALL` scans every component, not only web and security types. |
| `keep` | none | Components to keep with `SECURITY` scan, e.g. a bean your security configuration needs for real. Components that `@PreAuthorize`, `@PostAuthorize`, `@PreFilter` or `@PostFilter` read (`@roles.ADMIN`) are kept without it. |
| `classes`, `properties` | | Passed to `@SpringBootTest`. |

## The matrix is your test context

The snapshot describes the application context the test starts, which is not always the one you deploy:

- **Test configuration wins.** A `src/test/resources/application.yml` (or `config/application.yml`) hides the file of
  the same name in `src/main/resources`. If it changes security properties, the actuator base path or the exposed
  endpoints, the matrix shows the test values. JHipster apps, for example, get `/actuator` in the snapshot while
  production serves `/management`. Pass the production values with `properties` or a profile when they matter.
- **Test controllers get rows.** Controllers under `src/test/java` are found by component scanning like any other.
  Leave them out with `excludePaths`, for example `@AuthzSnapshotTest(excludePaths = "/api/test-only/**")`.

## What it does not see

The tool sees what Spring Security sees, nothing more:

- authorization written inside method bodies (`if (!item.owner().equals(user)) throw ...`);
- rules stored in a database, `HandlerInterceptor`s, and custom filters that reject requests before Spring Security.
  Custom filters are listed in the snapshot header as "not interpreted";
- rules that depend on headers, parameters, IP address or media type: those cells are `!`;
- WebFlux, and `RouterFunction`s (listed as `!`), Spring Data REST, a separate management port and `/error`. These are
  planned after 0.1;
- WebSocket and STOMP endpoints, and anything mapped by a `SimpleUrlHandlerMapping`. They are not MVC handlers, so they
  get no row, and an HTTP rule written only for them shows up as dead (AZ005).

Known limits of 0.1:

- A role that only exists through a role hierarchy gets no column unless you add it with `extraAuthorities`.
- Excluding paths keeps the role columns that only those paths used.
- A rule that only decides `!` rows can be reported as dead (AZ005); accept it in the baseline.
- Roles read from beans or static fields (`hasRole(@roles.ADMIN)`) become columns in method security annotations
  only. In an HTTP `access(...)` expression such a rule is `?`. A read next to a method argument
  (`hasRole(@roles.ADMIN) or #id == 1`) is `?` too.
- With `@AuthzSnapshotTest`, a component read by a method security expression (`hasRole(@roles.ADMIN)`) is kept
  automatically when component scanning finds it. A bean declared by a `@Bean` method in a configuration the slice
  leaves out is not: add that configuration to `keep`, or the cells that read it are `!` with a warning. Neither is a
  bean only an HTTP `access(...)` rule reads (those expressions cannot be read before the context starts), nor one that
  is only called (`@checker.canEdit(#id)`), whose cells are `?` anyway.
- `@AuthzSnapshotTest` switches infrastructure off by a deny-list of package words. Unusual infrastructure can be
  excluded with `properties = "spring.autoconfigure.exclude=..."`. Startup code that calls methods on a mocked
  dependency may need `keep` or `automock = false`.

## Install

```xml
<dependency>
  <groupId>es.gubia</groupId>
  <artifactId>authz-snapshot-junit</artifactId>
  <version>0.1.0-RC2</version>
  <scope>test</scope>
</dependency>
```

Gradle: `testImplementation("es.gubia:authz-snapshot-junit:0.1.0-RC2")`.

To try unreleased changes from `main`, build and install it locally (`./mvnw -B install -DskipTests`) and use
`0.1.0-SNAPSHOT`.

Requirements: Java 17+, Spring Security 6.5 or 7.x (Spring Boot 3.5 or 4.x), JUnit Jupiter 5.14+ or 6. Spring, Spring
Boot and Mockito are `provided`: the library uses the versions your application already has.

### Upgrading from 0.1.0-RC1 or RC2

`@AuthzSnapshotTest` moved to the package of `@AuthzSnapshot` and `AuthzReport`. Change one import:

```diff
-import es.gubia.authzsnapshot.junit.slice.AuthzSnapshotTest;
+import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
```

`report.assertNoFindings(Severity.WARNING)` still works. `report.assertNoWarnings()` does the same without importing
`Severity`, and `report.assertNoErrors()` is `assertNoFindings(Severity.ERROR)`.

### Also when upgrading from 0.1.0-RC1

RC1 named HTTP rules by position (`http c3#5 authenticated`); later versions name them by matcher
(`http c3 GET /api/items/** authenticated`). The first run after upgrading reports explanation-only changes on every row
decided by an HTTP rule, with no access changes. Check that the diff lists no access changes, then accept it once with
`-Dauthz.update=true` and commit the snapshot. Baseline keys (`authz-baseline.json`) do not change.

With `@AuthzSnapshotTest`, components read by method security expressions (`hasRole(@roles.ADMIN)`) are now part of
the slice. Rules that were `!` or `?` because of such a bean get their role columns and ✓/✗ cells: review the diff and
accept it the same way. A `keep` entry that was only there for such a component can go.

## API stability

From 0.1.0, the API is the package `es.gubia.authzsnapshot.junit`: `@AuthzSnapshotTest` and `@AuthzSnapshot` with
their attributes, and the `assert` methods of `AuthzReport`, plus the file formats documented in [docs/](docs/)
(snapshot, baseline, properties and reports). A test needs no other import from this library; the one exception is
`es.gubia.authzsnapshot.core.model.Severity`, the parameter of `assertNoFindings(Severity)`, which is stable too.

Everything else may change in any release, even a patch: the packages under `es.gubia.authzsnapshot.core`,
`es.gubia.authzsnapshot.servlet` and `es.gubia.authzsnapshot.junit.slice`, whose types are public only because the
modules call each other, and the `AuthzReport` methods that return their types (`result()`, `matrix()`, `findings()`,
`baselineResult()`), which are there for tooling.

## Building

```bash
./mvnw -B verify
```

The golden apps live in `fixtures/` and build on their own against Boot 3.5 and 4.0. See `.github/workflows/ci.yml`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Not affiliated with the Spring project: "for Spring Security" describes
what it works with.
