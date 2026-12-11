package securevault.comun;

public class DatosFirmaDecision {

    private IdOrden idOrden;
    private Decision decision;
    private NombreUsuario autorizador;
    private String huellaFirmaSolicitante;
    private MarcaTiempo marcaTiempo;

    public DatosFirmaDecision() {
    }

    public IdOrden getIdOrden() {
        return idOrden;
    }

    public void setIdOrden(IdOrden idOrden) {
        this.idOrden = idOrden;
    }

    public Decision getDecision() {
        return decision;
    }

    public void setDecision(Decision decision) {
        this.decision = decision;
    }

    public NombreUsuario getAutorizador() {
        return autorizador;
    }

    public void setAutorizador(NombreUsuario autorizador) {
        this.autorizador = autorizador;
    }

    public String getHuellaFirmaSolicitante() {
        return huellaFirmaSolicitante;
    }

    public void setHuellaFirmaSolicitante(String huellaFirmaSolicitante) {
        this.huellaFirmaSolicitante = huellaFirmaSolicitante;
    }

    public MarcaTiempo getMarcaTiempo() {
        return marcaTiempo;
    }

    public void setMarcaTiempo(MarcaTiempo marcaTiempo) {
        this.marcaTiempo = marcaTiempo;
    }
}
