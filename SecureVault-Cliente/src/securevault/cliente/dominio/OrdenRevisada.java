package securevault.cliente.dominio;

public final class OrdenRevisada {

    private String id;
    private String detalle;
    private boolean esDecidible;
    private String huellaFirma;

    public OrdenRevisada() {
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getDetalle() {
        return detalle;
    }

    public void setDetalle(String detalle) {
        this.detalle = detalle;
    }

    public boolean esDecidible() {
        return esDecidible;
    }

    public void setDecidible(boolean esDecidible) {
        this.esDecidible = esDecidible;
    }

    public String getHuellaFirma() {
        return huellaFirma;
    }

    public void setHuellaFirma(String huellaFirma) {
        this.huellaFirma = huellaFirma;
    }
}
