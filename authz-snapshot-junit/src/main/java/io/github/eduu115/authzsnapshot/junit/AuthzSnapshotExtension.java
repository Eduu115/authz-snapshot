package io.github.eduu115.authzsnapshot.junit;

import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.ParameterContext;
import org.junit.jupiter.api.extension.ParameterResolutionException;
import org.junit.jupiter.api.extension.ParameterResolver;

/**
 * Resolves {@link AuthzReport} parameters. The application context comes from {@code SpringExtension}, so the test
 * class must be a Spring test; without one, resolution fails with a message that says so. Registered by
 * {@link AuthzSnapshot}; users never reference it directly.
 */
public final class AuthzSnapshotExtension implements ParameterResolver {

    @Override
    public boolean supportsParameter(ParameterContext parameterContext, ExtensionContext extensionContext)
            throws ParameterResolutionException {
        return parameterContext.getParameter().getType() == AuthzReport.class;
    }

    @Override
    public Object resolveParameter(ParameterContext parameterContext, ExtensionContext extensionContext)
            throws ParameterResolutionException {
        throw new UnsupportedOperationException("AuthzSnapshotExtension is not implemented yet");
    }
}
