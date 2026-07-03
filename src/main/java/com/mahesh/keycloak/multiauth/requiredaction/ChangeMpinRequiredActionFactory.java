package com.mahesh.keycloak.multiauth.requiredaction;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

public class ChangeMpinRequiredActionFactory extends AbstractMpinRequiredActionFactory {

    @Override
    public String getId() {
        return MultiAuthConstants.RA_CHANGE_MPIN;
    }

    @Override
    public String getDisplayText() {
        return "Change MPIN";
    }

    @Override
    protected MpinRequiredAction.Mode mode() {
        return MpinRequiredAction.Mode.CHANGE;
    }
}
