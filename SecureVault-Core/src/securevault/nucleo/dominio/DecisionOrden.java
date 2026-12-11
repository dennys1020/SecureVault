package securevault.nucleo.dominio;

import securevault.comun.Decision;

public class DecisionOrden {

    private long idOrden;
    private long idAutorizador;
    private Decision decision;
    private long marcaTiempo;
    private String firma;

    public DecisionOrden() {
    }

    public long getIdOrden() {
        return idOrden;
    }

    public void setIdOrden(long idOrden) {
        this.idOrden = idOrden;
    }

    public long getIdAutorizador() {
        return idAutorizador;
    }

    public void setIdAutorizador(long idAutorizador) {
        this.idAutorizador = idAutorizador;
    }

    public Decision getDecision() {
        return decision;
    }

    public void setDecision(Decision decision) {
        this.decision = decision;
    }

    public long getMarcaTiempo() {
        return marcaTiempo;
    }

    public void setMarcaTiempo(long marcaTiempo) {
        this.marcaTiempo = marcaTiempo;
    }

    public String getFirma() {
        return firma;
    }

    public void setFirma(String firma) {
        this.firma = firma;
    }
}
