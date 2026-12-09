# M4 H results: a test slice that needs no infrastructure

Question: can `@AuthzSnapshotTest` start only what the authorization analysis needs, with no database, broker or cache
running, and create a mock for every dependency that is missing, on Spring Boot 3.5 and 4?

**Verdict: yes, on both lines, with one build of the library.** The approach that works is a Spring Framework
`ContextCustomizerFactory` that (1) switches off infrastructure auto-configuration, (2) filters component scanning down
to web and security types, and (3) installs an autowiring fallback that mocks what is still missing. Reusing the
framework's own `@WebMvcTest` also starts and mocks, but silently drops actuator, so it is not enough on its own.

## What was built

* `fixtures/automock/`: the **orders-service** fixture, written to look like one of the author's microservices and to be
  impossible to start without infrastructure. Shared sources in `src/`, standalone builds `boot35/` (Boot 3.5.16, Security
  6.5) and `boot4/` (Boot 4.0.10, Security 7.0), like the golden. It has:
  Spring Data JPA over PostgreSQL (`spring.datasource.url` points to a closed port, `ddl-auto=validate`); a
  `KafkaTemplate` producer, an `@EnableKafka` configuration and a `@KafkaListener`; Redis (`StringRedisTemplate`, a
  `RedisCacheManager` with `@EnableCaching`); services with constructor-injected repositories and templates;
  `@Value("${app.jwt.secret}")` with no value anywhere (on a service and on a filter field, plus a `long` ttl); a
  `@Component` `JwtAuthenticationFilter` that depends on a service and is added to the chain in `SecurityConfig`;
  `@EnableMethodSecurity` with `@PreAuthorize`, including `@securityBean.check(#id)` on a bean that needs a repository;
  a `RoleHierarchy`; a `@RestControllerAdvice`; actuator (`health,info`); an `ApplicationRunner` that seeds the
  database; a controller that takes an `ObjectProvider<X>`, a `List<X>` and a field-injected collaborator. Every
  controller body throws.
* `fixtures/automock/expected/authz-snapshot.md`: 15 rows, written **by hand from the configuration before anything ran**
  (using `docs/snapshot-format.md` and the golden file as format references). It matched the output byte for byte the
  first time it was compared, and was never edited afterwards.
* `spikes/spike-automock/`: the three approaches below, as tests that run on both lines.
* Phase 2 (the library): `authz-snapshot-junit`, package `io.github.eduu115.authzsnapshot.junit.slice`.

## Method

For each approach and each Boot line, the same checks (`AbstractSliceChecks`): context starts; **nothing connects**
(the datasource, Kafka and Redis addresses are pointed at a local server that counts accepted connections; a positive
control starts the plain application against it and the counter goes to 1, so the sentinel does detect attempts);
startup below 10 s; `AuthzAnalyzer.analyze(context).toMarkdown()` equals the hand-written snapshot byte for byte; the
real `JwtAuthenticationFilter` (not a mock) is in the `FilterChainProxy`; `@Value` got a default; the `ObjectProvider`,
the `List<X>` and the field are injected; mocks exist for what is missing and are never created for what exists; no
controller body ran.

Control: **the plain application does not start** on either line (`HibernateException: Unable to determine Dialect
without JDBC metadata`, caused by `Connection to 127.0.0.1:1 refused`, after about 1.9 s), so the fixture really needs
infrastructure.

## Results

All numbers are from this server (Java 21), Maven Surefire, one JVM per measurement unless noted. "Cold" is the first
context of a fresh JVM; "warm" is a later context in the same JVM.

| Approach | Boot 3.5.16 | Boot 4.0.10 |
|---|---|---|
| **(a1)** customizer, **full scan**, infrastructure auto-config off | **Context fails**: `NoSuchBeanDefinitionException: No bean named 'kafkaListenerContainerFactory'` (0.4 s) | same |
| **(a1')** same, with `@EnableKafka` + listener removed from the scan | 5/5 pass, 0 connections, cold 3.15 s, snapshot identical | 5/5 pass, 0 connections, cold 3.14 s, snapshot identical |
| **(a2)** customizer, **filtered scan** (web + security types), infrastructure auto-config off | **5/5 pass**, 0 connections, cold **2.68 s** (warm 0.3 s), snapshot identical | **5/5 pass**, 0 connections, cold **2.68 s** (warm 0.3 s), snapshot identical |
| **(b)** `@WebMvcTest` + `@Import(SecurityConfig.class)` + mock fallback | starts (cold 1.97 s), 0 connections, mocks fine; **snapshot 4 actuator rows short**: 4/5 | same; 4/5 |

### (a1) Full scan

Mocking works across the whole application: with `@EnableKafka` and the listener out of the way, the real services are
created with mocked repositories, templates and a mocked `RedisConnectionFactory` for the cache manager, the runner runs
against a mocked repository, and the snapshot is identical to the hand-written one. But `@EnableKafka` looks
`kafkaListenerContainerFactory` up **by name** at startup. A by-name lookup is not an injection point, so no fallback on
autowiring can fill it. The same is expected (from how they work; the fixture only exercises Kafka) of `@EnableCaching` (a `CacheManager`
looked up at `afterSingletonsInstantiated`), `@EnableJpaRepositories` (a bean reference to `entityManagerFactory`),
`@EnableJpaAuditing` and similar, all common in real services. Scanning everything is therefore not a safe default: whether it works depends on
which `@Enable...` annotations the application has. It stays available as `scan = Scan.ALL`.

### (a2) Filtered scan: the recommended design

Only these are scanned: controllers and controller advice, the application class, any class whose type hierarchy contains
a servlet `Filter`, an MVC configurer/interceptor or anything in `org.springframework.security`, and `@Configuration`
classes that enable web/method security or declare a bean of one of those types. Services, repositories, listeners,
runners and infrastructure configuration are not loaded, so `@EnableKafka`, `@EnableCaching` and the runner never
exist. Spring Boot's own filter mechanism (`TypeExcludeFilter` beans) is used; classes are read from the class files and
never loaded.

On both lines the context starts without a single connection, the security chain is the real one (the custom filter is
present and is a real object), method security works (`@PreAuthorize` rows with `?` for `@securityBean`), and the
analysis equals the hand-written snapshot.

Mocked beans that security itself uses do not change a verdict. Two contexts were compared against the same expected
file: the default (the JWT filter's `JwtService` and the repositories are mocks, `securityBean` does not exist) and one
that keeps the real `securityBean` component with a mocked repository (`keep = OrderAccessChecker.class`). Both give the
identical snapshot, on both lines. That is expected: a custom filter is only listed, and `@bean` references go through the
three-valued evaluator and come out as `?` without ever resolving the bean.

### (b) The framework's web slice

`@WebMvcTest` (all controllers, security imported by hand) plus the same fallback starts in 2 s and mocks everything it
needs, on both lines. It misses the four `/actuator` rows, because the slice does not auto-configure actuator. The result
is a snapshot that **looks configured and is incomplete**, which is the failure the project rule about defaults forbids.
Fixing it means adding actuator auto-configurations by hand, and those class names changed between Boot lines. It also
needs a different `@WebMvcTest` import per line (see below).

### What mocks were created

Constructor, field, `@Bean` method parameter, `@Value`, `ObjectProvider<X>` and `List<X>`:

| Case | Result |
|---|---|
| Constructor parameter (`OrderController(OrderService)`) | Mock, registered as a singleton, shared by every other injection point of that type |
| `@Autowired` field of a type with no bean (`ReportCache`) | Mock |
| `@Bean` method parameter (`cacheManager(RedisConnectionFactory)`, full scan only) | Mock |
| `@Value("${app.jwt.secret}")` on a field and on constructor parameters; `int`/`long`/`boolean`/`Duration` | A default of the wanted type (non-blank text, `0`, `false`, `Duration.ZERO`); a value that is set, or has its own `:default`, is used |
| `ObjectProvider<X>`, `Optional<X>`, `@Autowired(required = false)` | Left alone: already allowed to be absent (`getIfAvailable()` is `null`). **Not** mocked, on purpose |
| `List<X>` / `Set<X>` / `Map<String,X>` / `X[]` with no bean | Empty. (If a mock of `X` was created earlier for another injection point, later groups of `X` include it; harmless, but order dependent) |
| A final class | Mocked (Mockito's inline mock maker) |
| `ApplicationContext`, `BeanFactory`, current request, `Environment` | Not mocked. See the bug below |

### One bug found by the PoC

The first version decided "missing" with `getBeanNamesForType`. That is wrong for resolvable dependencies that are not
beans (`ApplicationContext`, `BeanFactory`, `ServletRequest`...): the fallback mocked the `ApplicationContext`, and the
context failed in unrelated places (`MeterRegistryPostProcessor`, `HttpSecurity`). The final version asks Spring first
(`resolveDependency`) and only mocks what Spring itself reports as `NoSuchBeanDefinitionException`, so qualifiers,
generics, primary beans and resolvable dependencies keep their normal meaning, and an existing bean can never be replaced.
The cheap pre-check keeps the common path (a bean exists) completely untouched.

## What is stable between Boot 3.5 and 4, and what is not

| Stable (same name, same package) | Moved or changed |
|---|---|
| `@SpringBootTest` (`org.springframework.boot.test.context`, now in `spring-boot-test`) | `@WebMvcTest` and every `@AutoConfigure...` (`...test.autoconfigure.web.servlet` to `...webmvc.test.autoconfigure`, new module `spring-boot-webmvc-test`) |
| `TypeExcludeFilter` (`org.springframework.boot.context`, `spring-boot`) | `@TypeExcludeFilters` (`...test.autoconfigure.filter` to `...test.context.filter.annotation`) |
| `ContextCustomizerFactory` / `ContextCustomizer` and `META-INF/spring.factories` (Spring Framework) | Almost every auto-configuration class name (`...autoconfigure.jdbc.DataSourceAutoConfiguration` to `...jdbc.autoconfigure...`; `KafkaAutoConfiguration`, `DataRedisAutoConfiguration`, `HibernateJpaAutoConfiguration` in new packages) |
| `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports` and the `spring.autoconfigure.exclude` property | Some infrastructure auto-configurations are not on the classpath at all on 4.x unless their module is, which the imports file reflects (3.5: 279 imported, 141 selected as infrastructure; 4.0: 127 imported, 40 selected) |
| `ContextAnnotationAutowireCandidateResolver`, `DependencyDescriptor`, `DefaultListableBeanFactory#resolveDependency` | |
| `@AliasFor` on a meta-annotation, `MergedAnnotations` | |

So the library depends only on the left column. Infrastructure auto-configurations are selected from the imports file on
the test classpath, by **package segments and class-name words** (`jdbc`, `jpa`, `kafka`, `redis`, `cache`, `flyway`, `data`,
the metrics exporters...), not by listing class names, which is what survives the package moves.

## Recommended design (and what was implemented)

**Module layout: it lives in `authz-snapshot-junit`, in package `junit.slice`. No new module, no per-line code, nothing
chosen at runtime.** Spring Boot (`spring-boot`, `spring-boot-test`) and Mockito are `provided`, compiled against Boot
3.5.16 and Mockito 5.20; the same jar runs on Boot 3.5.16 and 4.0.10. This was verified: the library is built once, and
`fixtures/automock/boot35` and `boot4` both run all 10 tests green with it. The unit tests of the module also pass in the
CI line with Spring Framework 7.0.11 / Security 7.0.9 / JUnit 6.0.3.

* `@AuthzSnapshotTest` is `@AuthzSnapshot` + `@SpringBootTest`, with `snapshot`, `title`, `extraAuthorities` and
  `excludePaths` aliased to `@AuthzSnapshot`, and `classes` and `properties` aliased to `@SpringBootTest`. Own
  attributes: `automock` (default `true`; `false` gives Spring's own message about the missing bean), `noMock` (types never
  mocked), `scan` (`SECURITY`, the default, or `ALL`) and `keep` (extra components the filtered scan keeps).
* `AuthzSnapshotTestContextCustomizerFactory` is registered in `META-INF/spring.factories`. It returns `null` for any
  class not annotated with `@AuthzSnapshotTest`, so the jar on the classpath changes no other test. The customizer
  compares by value (the options), so identical test classes share the cached context.
* The types that were mocked are logged once per context at INFO, and are available as the `AutomockRegistry` bean.
* `META-INF/aot.factories` is **not** provided: the slice is a test-time feature and AOT/native tests are out of scope.

Why not the alternatives: a separate module would only be needed if the slice had to compile against Boot-line specific
classes, and it does not; per-line code chosen at runtime is exactly what the stable column above avoids.

## Known limits (to go in the README)

* Deny-list of infrastructure auto-configuration. A new kind of infrastructure that the word list does not know would not
  be switched off and could try to connect. The sentinel test is the guard in this repo; users can add
  `spring.autoconfigure.exclude` in `@AuthzSnapshotTest(properties = ...)`, which is merged.
* `@ConfigurationProperties` types that are not scanned are bound for real with Boot's `Binder` against the context
  environment (declared defaults plus what the test sets), never mocked; if binding fails they fall back to a mock and a
  warning is logged. Added after the PoC; validation annotations are not applied.
* Code that runs at startup against a mock (a `@PostConstruct` or runner that does `repository.findX().orElseThrow()`) can
  fail; with the default scan such classes are not loaded.
* `scan = ALL` hits the by-name lookups described under (a1).
* The filter is a heuristic over class files: a plain `@Component` that security needs, and whose type is not in Spring
  Security's hierarchy, must be listed in `keep`. Verdicts did not depend on one in the fixture.
* Mockito's inline mock maker self-attaches on Java 21+ and prints a JDK warning; it is the default of Mockito 5 and what
  `spring-boot-starter-test` users already have.
* The slice is Servlet/MVC only, like the analyzer.

## Reproduce

```
./mvnw -B install -DskipTests
cd fixtures/automock/boot35 && ./mvnw -B test     # and boot4
cd spikes/spike-automock/boot35 && ./mvnw -B test # the PoC: the (b) test is expected to fail on the 4 actuator rows
```

Every Maven run here went through the shared lock and a 2 GB cap (`flock ... systemd-run --user --scope -p MemoryMax=2G
-p MemorySwapMax=0`).
