package es.gubia.authzsnapshot.core.spel;

import java.util.Collection;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * A context read passed to an authority predicate, for example {@code @roles.ADMIN} in {@code hasRole(@roles.ADMIN)}.
 * Its value names the authorities, but only something holding the application context can read it.
 *
 * @param expression the read as written, for example {@code @roles.ADMIN} or {@code T(com.example.Roles).ADMIN}
 * @param rolePrefix the prefix the predicate adds, as {@code hasRole}/{@code hasAnyRole} do; empty for the
 *     {@code hasAuthority} family
 */
public record AuthorityRead(String expression, String rolePrefix) {

    public AuthorityRead {
        Objects.requireNonNull(expression, "expression");
        rolePrefix = rolePrefix == null ? "" : rolePrefix;
    }

    /**
     * The authority names a read value stands for, with the prefix applied the way {@code hasRole} applies it. Empty
     * when the value is not a {@code String}, a {@code String[]} or a collection of strings, or holds a {@code null}.
     */
    public Optional<Set<String>> authorities(Object value) {
        Collection<?> items;
        if (value instanceof String single) {
            items = Set.of(single);
        } else if (value instanceof String[] array) {
            items = java.util.Arrays.asList(array);
        } else if (value instanceof Collection<?> collection) {
            items = collection;
        } else {
            return Optional.empty();
        }
        Set<String> names = new TreeSet<>();
        for (Object item : items) {
            if (!(item instanceof String name)) {
                return Optional.empty();
            }
            names.add(rolePrefix.isEmpty() || name.startsWith(rolePrefix) ? name : rolePrefix + name);
        }
        return Optional.of(names);
    }
}
