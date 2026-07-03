package com.mahesh.keycloak.multiauth.requiredaction;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

public class SetMpinRequiredActionFactory extends AbstractMpinRequiredActionFactory {

    @Override
    public String getId() {
        return MultiAuthConstants.RA_SET_MPIN;
    }

    @Override
    public String getDisplayText() {
        return "Set MPIN";
    }

    @Override
    protected MpinRequiredAction.Mode mode() {
        return MpinRequiredAction.Mode.SET;
    }
}
