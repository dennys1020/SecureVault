package securevault.comun;

public final class DatosFirmadosComun {

    private static final String PREFIJO_ORDEN = "SV-ORDEN|v1|";
    private static final String PREFIJO_DECISION = "SV-DECISION|v1|";
    private static final String SEPARADOR = "|";

    private DatosFirmadosComun() {
    }

    public static byte[] paraOrden(DatosFirmaOrden orden) {
        return CriptoComun.aUtf8(PREFIJO_ORDEN + orden.getSolicitante().getValor()
                + SEPARADOR + orden.getMonto().aTextoCanonico()
                + SEPARADOR + orden.getBeneficiario().getValor()
                + SEPARADOR + orden.getDescripcion().getValor()
                + SEPARADOR + orden.getHashDocumento()
                + SEPARADOR + orden.getMarcaTiempo().getMilisegundos());
    }

    public static byte[] paraDecision(DatosFirmaDecision decision) {
        return CriptoComun.aUtf8(PREFIJO_DECISION + decision.getIdOrden().getValor()
                + SEPARADOR + decision.getDecision().getCodigo()
                + SEPARADOR + decision.getAutorizador().getValor()
                + SEPARADOR + decision.getHuellaFirmaSolicitante()
                + SEPARADOR + decision.getMarcaTiempo().getMilisegundos());
    }
}
