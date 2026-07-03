package com.mahesh.keycloak.multiauth.requiredaction;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

public class ResetMpinRequiredActionFactory extends AbstractMpinRequiredActionFactory {

    @Override
    public String getId() {
        return MultiAuthConstants.RA_RESET_MPIN;
    }

    @Override
    public String getDisplayText() {
        return "Reset MPIN";
    }

    @Override
    protected MpinRequiredAction.Mode mode() {
        return MpinRequiredAction.Mode.RESET;
    }
}
