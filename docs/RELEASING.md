# Releasing to Maven Central

Published versions are permanent: they cannot be deleted or overwritten. A broken
release is fixed by publishing the next version.

## One-time setup (maintainer)

1. Sign in to <https://central.sonatype.com> with the `Eduu115` GitHub account and check
   that the namespace `es.gubia` is verified (it is proven with a DNS TXT record on
   `gubia.es`, so the domain must stay registered).
2. Generate a user token (*View Account → Generate User Token*) and store it in
   `~/.m2/settings.xml` (`chmod 600`), never in the repository:

   ```xml
   <settings>
     <servers>
       <server>
         <id>central</id>
         <username>TOKEN_USERNAME</username>
         <password>TOKEN_PASSWORD</password>
       </server>
     </servers>
   </settings>
   ```

3. Create a GPG key (`gpg --full-generate-key`) and publish the public part:
   `gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>`.

## Cutting a release

1. Set the release version in the parent and the three modules (`0.1.0-SNAPSHOT` →
   `0.1.0`), commit, and tag `v0.1.0`.
2. Deploy: `./mvnw -Prelease clean deploy`. GPG asks for the key passphrase.
   The profile builds sources and javadoc jars, signs everything and uploads one bundle
   (parent POM + core, servlet, junit; fixtures and spikes are not modules and never
   ship). `autoPublish` is off, so the deployment stops at **Validated**.
3. Review the deployment in the Central Portal (*Deployments*) and press **Publish**,
   or **Drop** it if something is wrong. Only Publish is irreversible.
4. Bump to the next `-SNAPSHOT` version and push.

## Checking the profile without a key

`./mvnw -Prelease -Dgpg.skip -DskipTests verify` builds the sources and javadoc jars
without signing or uploading anything. Do not run `deploy` without real credentials.
