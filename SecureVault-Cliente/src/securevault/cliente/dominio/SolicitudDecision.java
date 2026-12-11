package securevault.cliente.dominio;

import java.util.Arrays;

import securevault.comun.Decision;

public final class SolicitudDecision {

    private static final char CARACTER_NULO = '\0';

    private OrdenRevisada orden;
    private Decision decision;
    private char[] pin;

    public SolicitudDecision() {
    }

    public OrdenRevisada getOrden() {
        return orden;
    }

    public void setOrden(OrdenRevisada orden) {
        this.orden = orden;
    }

    public Decision getDecision() {
        return decision;
    }

    public void setDecision(Decision decision) {
        this.decision = decision;
    }

    public char[] getPin() {
        return pin;
    }

    public void setPin(char[] pin) {
        this.pin = pin;
    }

    public void borrarPin() {
        if (pin != null) {
            Arrays.fill(pin, CARACTER_NULO);
        }
    }
}
