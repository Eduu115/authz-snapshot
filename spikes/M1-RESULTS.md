# M1 results: smoke tests of the risky techniques

Both spikes are standalone Maven projects (not part of any reactor), Java 17 source level, run on Java 21:

| Spike | Boot | Spring Security | Spring Framework |
|---|---|---|---|
| `spike-boot35` | 3.5.16 | 6.5.11 | 6.2.x line shipped by Boot 3.5 |
| `spike-boot4` | 4.0.10 | 7.0.9 | 7.0.x |

Run (memory-limited, one spike at a time):

```
cd spikes/spike-boot35 && systemd-run --user --scope -q -p MemoryMax=2G -p MemorySwapMax=0 ./mvnw -B -T1 test
cd spikes/spike-boot4  && systemd-run --user --scope -q -p MemoryMax=2G -p MemorySwapMax=0 ./mvnw -B -T1 test
```

20 tests per spike, all green. Tests print their raw observations as `OBS|<technique>|...` lines on stdout.
Every expectation is written by hand from the rules in `SecurityConfig` and the annotations, never copied from the
output of the technique under test. No assertion was weakened: where behavior differs between versions or a naive
form fails, the test asserts the observed behavior explicitly and is named `..._documentsFailure` (no `@Disabled`
test exists).

## Summary

| # | Technique | Security 6.5 | Security 7.0 |
|---|---|---|---|
| 1 | Synthetic request selects the chain | WORKS | WORKS |
| 1b | Same with `spring.mvc.servlet.path=/app` | WORKS WITH CAVEATS | WORKS WITH CAVEATS |
| 2 | `AuthorizationFilter#getAuthorizationManager().authorize(...)` | WORKS WITH CAVEATS | WORKS |
| 3 | `AuthorizationAdvisor.invoke(SimpleMethodInvocation)` (role-only SpEL) | WORKS | WORKS |
| 3b | Same for argument-dependent SpEL (`#id == 42`) | FAILS (as predicted, not reliable) | FAILS (same) |
| 4 | Reflection on `ObservationAuthorizationManager` / RMDAM `mappings` | WORKS (no `--add-opens`) | WORKS (no `--add-opens`) |
| 5 | Sentinel advice oracle (299) | WORKS | WORKS |

The only real failure is 3b, which the design already expected. Nothing blocks M2.

## Test fixtures

* Two chains: `@Order(1)` `securityMatcher("/admin/**")` requires ADMIN; default chain (`/public/**` and
  `/actuator/health` permitAll, `anyRequest().authenticated()`). CSRF off, HTTP Basic. `@EnableMethodSecurity`.
* `RoleHierarchy` ADMIN > TEACHER > STUDENT; an `ObservationRegistry` bean with one handler (see technique 4).
* Each chain has a `ChainMarkerFilter` that writes the response header `X-Chain`, so a MockMvc call proves which chain
  a REAL request used.
* Test-only `SentinelOracleConfig`: `EntryProbe` aspect (order `HIGHEST_PRECEDENCE`, records that the request reached
  the controller proxy, i.e. HTTP layer granted), `SentinelAspect` (order `LOWEST_PRECEDENCE`, throws a sentinel),
  `SentinelAdvice` (`@RestControllerAdvice`, maps the sentinel to HTTP 299).
* A static counter (`ControllerBodyProbe.EXECUTIONS`) is incremented by every controller body before it throws. It is
  asserted to be 0 in every test that could reach a controller.

## Technique 1: synthetic request selects the security chain

Test: `SyntheticRequestChainMatchingTest`, `ServletPathChainMatchingTest`.

Observed: iterating `FilterChainProxy#getFilterChains()` and taking the first chain whose `matches(request)` is true
selects exactly the chain a real MockMvc request used (proved with `X-Chain`) for all 8 endpoints, in both versions.
`/admin/stats` is the admin chain, everything else the default chain. Nothing was dispatched, no controller ran.

Synthetic request form that works in both versions: `MockHttpServletRequest(method, contextPath + servletPrefix + path)`
with `contextPath=""`, `servletPath=servletPrefix`, `pathInfo=path`, dispatcher `REQUEST` (this is also what MockMvc
produces). `Spike.Form` names three spellings; see technique 2 for why the spelling matters.

### servletPath variant (`spring.mvc.servlet.path=/app`)

| Synthetic form (requestURI always has `/app`, except the last row) | 6.5 chain for `/admin/stats` | 7.0 chain for `/admin/stats` |
|---|---|---|
| servletPath=`/app`, pathInfo=path (MockMvc / Tomcat prefix mapping) | admin (correct) | admin (correct) |
| servletPath=`/app`+path, pathInfo=null | default (WRONG) | admin |
| servletPath=`/app`, pathInfo=null | admin | admin |
| servletPath=``, URI has `/app` | default (WRONG) | admin |
| URI WITHOUT `/app`, servletPath=`` | admin (lenient) | default (WRONG, documented by a test) |

Takeaways:
* Real requests (MockMvc with `.servletPath("/app")`) and the faithful synthetic form agree in both versions.
* 6.5 chain selection is silently wrong when the URI has the prefix but `servletPath` is empty. 7.0 is the opposite:
  it needs the prefix in the request URI (Boot builds the `PathPatternRequestMatcher` with the servlet path as base
  path) and is wrong without it. Both failures are silent (no exception).
* So the synthetic request must carry the real prefix in BOTH requestURI and servletPath, and the prefix has to come
  from the application (`spring.mvc.servlet.path`, `DispatcherServletPath` bean, or the `ServletContext`), never be
  guessed. The context path is not covered here (always `""`).
* Caveat: "real" here means MockMvc, not a real container. A RANDOM_PORT run was deliberately not done.

## Technique 2: HTTP layer black box

Test: `HttpLayerBlackBoxTest`.

APIs: `AuthorizationFilter#getAuthorizationManager()` (public in 6.5.11 and 7.0.9) returns
`AuthorizationManager<HttpServletRequest>`; call `authorize(Supplier<Authentication>, request)` which returns
`AuthorizationResult` (nullable, null counts as granted). `check` is never used. Each chain has exactly one
`AuthorizationFilter`.

Comparison design. MockMvc with the sentinel sees HTTP AND method layers, so 401/403 only proves an HTTP denial on
endpoints without method security. To get an exact HTTP-layer ground truth for every endpoint, the `EntryProbe`
aspect (runs before every security interceptor) records "reached the controller proxy" = "HTTP layer granted". Per
endpoint x subject (8 endpoints x 5 subjects = 40 cells):
1. black box == hand-written HTTP table;
2. black box == "reached the controller proxy" in a real MockMvc request (controller endpoints);
3. HTTP denied implies MockMvc 401/403; and on endpoints without method security, black box == sentinel result
   (299 = granted, 401/403 = denied; actuator: 200 instead of 299).

Observed: 40/40 cells agree in 6.5 and 7.0. Anonymous gets 401, authenticated gets 403 where denied. Role hierarchy
is applied (TEACHER does not pass the ADMIN chain, ADMIN does). The managers are wrapped in
`ObservationAuthorizationManager` in both versions.

Caveats (important, found by a failing first run):
* **6.5 silently gives wrong answers for a naive request.** With `servletPath=""` and `pathInfo=null`
  (only `requestURI` set), `AntPathRequestMatcher` reads `servletPath + pathInfo`, no rule matches, evaluation falls
  through to `anyRequest().authenticated()`, and `/public/hello` is reported DENIED for anonymous. No exception.
  Documented by `naiveRequestWithoutPathInfoSilentlyGivesWrongAnswers_documentsFailure` (boot35). Using
  `pathInfo=path` (MockMvc style) or `servletPath=path, pathInfo=null` (Tomcat style) both give correct results.
* **7.0 does not have this problem**: the same naive request gives the right answers
  (`naiveRequestWithoutPathInfoWorksInSecurity70`, boot4).
* **6.5 `requestMatchers("/x/**")` yields a `DeferredRequestMatcher[Mvc, Ant]`.** It picks Mvc only if the request
  carries MockMvc's `MVC_RESULT_ATTRIBUTE` or the request's `ServletContext` has a DispatcherServlet registration.
  A synthetic request has a plain `MockServletContext` (no registrations), so it uses the Ant matcher, while a real
  container request would use the Mvc matcher. They agree on this app (also checked by forcing the MockMvc attribute),
  but they can differ for apps with MVC-specific matching. Untested: passing the app's own `ServletContext` to the
  synthetic request. 7.0 uses `PathPatternRequestMatcher` directly, so the question disappears.

## Technique 3: method layer trick

Test: `MethodLayerTrickTest`.

APIs: `ApplicationContext#getBeansOfType(AuthorizationAdvisor.class)`; keep those where
`getPointcut().getClassFilter().matches(clazz)` and `getPointcut().getMethodMatcher().matches(method, clazz)`; set a
`SecurityContextImpl` holding the synthetic `Authentication` in `SecurityContextHolder`; call
`advisor.invoke(new SimpleMethodInvocation(controllerBean, method, nullArgs))`. `proceed()` of
`SimpleMethodInvocation` throws `UnsupportedOperationException` (same in 6.5.11 and 7.0.9).

Observed (identical in both versions):
* Five `AuthorizationAdvisor` beans, all `DeferringMethodInterceptor` except secure-result: preFilter (100),
  preAuthorize (200), postAuthorize (500), postFilter (600), authorizeReturnObject (450). Only the preAuthorize one
  matches `update`, `delete` and `create`; none matches `get`.
* Role-only endpoints (PUT, POST): trick == hand-written table == MockMvc for every subject whose request reaches the
  method layer. Anonymous never reaches it through MockMvc (HTTP layer blocks it), so for anonymous only the
  hand-written table applies (trick says DENIED, correct).
* `UnsupportedOperationException` = granted, `AccessDeniedException` (really `AuthorizationDeniedException`) =
  denied. Both caught as expected; nothing needed "review".
* Role hierarchy IS applied: ADMIN passes `hasRole('TEACHER')`, STUDENT does not.
* Controller body never ran (counter stays 0).
* **Argument-dependent SpEL is NOT reliable, as predicted.** `hasRole('ADMIN') or #id == 42` with `args=[null]` is
  DENIED for every non-admin (including anonymous), and with `[1]` too, while the truth for id 42 is GRANTED for
  every authenticated subject (MockMvc 299 for STUDENT on `DELETE /api/items/42`). With the right concrete argument
  (`[42L]`) the interceptor is exact. A null argument does not raise an error, it silently evaluates to false: a
  false DENY, which is the dangerous direction. The 3-valued evaluator in the design is justified. (The probe with a
  concrete value works too, but you cannot enumerate values.)
* Proxy vs raw target: all three work, with identical results: the CGLIB proxy bean
  (`ItemController$$SpringCGLIB$$0`), the unwrapped target (`AopTestUtils.getUltimateTargetObject`) and even a fresh
  `new ItemController()`. Only the method-level annotation was exercised. A target of `"a string"` also "worked", but
  that is only because the annotation sits on the method; class-level or interface-level annotations resolved from
  the target class were NOT tested. `null` target: 6.5 gives `IllegalArgumentException("Candidate object must not be
  null")` (i.e. REVIEW), 7.0 grants. Recommendation: pass the bean from the context (the proxy); do not pass null.

## Technique 4: white-box reflection

Test: `WhiteBoxReflectionTest`. No `--add-opens` needed (Spring Security is on the classpath, not a named module);
`ReflectionUtils.makeAccessible` is enough on Java 21. If an app puts the library on the module path this would need
`--add-opens`; not tested.

Exact private fields (identical names in both versions, one generic type differs):

| Class | Field | 6.5.11 | 7.0.9 |
|---|---|---|---|
| `ObservationAuthorizationManager` | `delegate` | `AuthorizationManager<T>` | same |
| (same class) | others | `registry`, `convention`, `messages`, `handler` | same |
| `RequestMatcherDelegatingAuthorizationManager` | `mappings` | `List<RequestMatcherEntry<AuthorizationManager<RequestAuthorizationContext>>>` | `List<RequestMatcherEntry<AuthorizationManager<? super RequestAuthorizationContext>>>` |
| `RequestMatcherEntry` | `requestMatcher`, `entry` | public getters `getRequestMatcher()`, `getEntry()` | same |
| `AuthorityAuthorizationManager` | `authorities` | `Set<String>` (e.g. `[ROLE_ADMIN]`) | same |
| `SingleResultAuthorizationManager` | `result` | `AuthorizationResult` (granted=true for permitAll) | same |

Observed:
* `AuthorizationFilter#getAuthorizationManager()` is an `ObservationAuthorizationManager` in both versions (needs the
  non-noop `ObservationRegistry` bean; with a registry that has no handler the wrapper may not be applied, not
  tested). Its `delegate` is a `RequestMatcherDelegatingAuthorizationManager` in every chain.
* Rule order is preserved: default chain rule #1 `/public/**`, #2 `/actuator/health`, #3 any request.
* First matching rule per endpoint equals the hand-written rule number for all 8 endpoints.
* Matcher classes and `toString`: 6.5 `DeferredRequestMatcher` with `Deferred [Mvc [pattern='/public/**'], Ant
  [pattern='/public/**']]`, `AnyRequestMatcher` ("any request"). 7.0: `PathPatternRequestMatcher`
  with `PathPattern [/public/**]`. The matcher CLASS differs by version, so the adapter has to treat matchers
  opaquely or by name.
* Manager classes: `SingleResultAuthorizationManager` (permitAll AND denyAll; only the private `result` tells them
  apart, `toString` is the default `Object` one), `AuthenticatedAuthorizationManager` (no useful toString),
  `AuthorityAuthorizationManager` (`toString` = `AuthorityAuthorizationManager[authorities=[ROLE_ADMIN]]`).
* `RequestMatcherDelegatingAuthorizationManager` has a static `DENY` field: a request that no rule matches is denied.

## Technique 5: sentinel oracle

Test: `SentinelOracleTest` (also the basis of the comparisons in techniques 2 and 3).

Observed (identical in both versions): for 8 endpoints x 5 subjects, MockMvc returns 299 when granted and 401
(anonymous) or 403 (authenticated) when denied, matching the hand-written effective table, and no controller body
executed. Actuator is not a `@RestController`, so it returns 200 when granted (the oracle maps 200 to granted for
non-controller endpoints).

Advisor chain of the `ItemController` proxy, outermost first (same in 6.5.11 and 7.0.9):

| Order | Advisor |
|---|---|
| -2147483648 (`HIGHEST_PRECEDENCE`) | `EntryProbe` aspect (test) |
| -2147483647 | `ExposeInvocationInterceptor` |
| 200 | `DeferringMethodInterceptor` (preAuthorize), `AuthorizationInterceptorsOrder.PRE_AUTHORIZE` |
| 2147483647 (`LOWEST_PRECEDENCE`) | `SentinelAspect` (test) |

`AuthorizationInterceptorsOrder`: FIRST=MIN_VALUE, PRE_FILTER=100, PRE_AUTHORIZE=200, SECURED=300, JSR250=400,
SECURE_RESULT=450, POST_AUTHORIZE=500, POST_FILTER=600, LAST=MAX_VALUE. `LOWEST_PRECEDENCE` equals `LAST`
(nothing in Spring Security uses `LAST`, so the sentinel is still innermost). Note that `@PostAuthorize` (500) runs
AFTER the controller method, so it can never be observed through this oracle: the sentinel short-circuits before it.
Spring Boot's AOP auto-configuration is enough for `@Aspect` beans to join the same proxy as method security.

## What this means for 02-diseno.md

* 4.3: the synthetic request must set `pathInfo` (or `servletPath` to the full path) and must carry the application's
  servlet prefix in BOTH `requestURI` and `servletPath`. The "servletPath empty" recipe is silently wrong in 6.5 for
  anything beyond chain selection. Add a startup self-check (e.g. a `permitAll`-style probe) or the golden app will
  not catch it for users with different layouts.
* 4.4: works as designed. Add: the Ant-vs-Mvc matcher choice in 6.5 (`DeferredRequestMatcher`) depends on the
  request's `ServletContext`.
* 4.5: works for role-only expressions. Null arguments yield false DENY, so the 3-valued evaluator is mandatory, and
  the classification "known leaves" must be strict. `AuthorizationDeniedException` is an `AccessDeniedException`.
* 5: reflection works without `--add-opens`; list the exact fields above. Matcher classes differ per version, and
  `SingleResultAuthorizationManager` needs its `result` field to tell permitAll from denyAll.
* 9: the sentinel oracle works as designed; use the `EntryProbe` idea to get an exact HTTP-layer ground truth.
* Not covered in M1: `@Secured`, `@RolesAllowed`, class-level and interface annotations, multiple servlets,
  management port, `web.ignoring()`, real container, CSRF.
