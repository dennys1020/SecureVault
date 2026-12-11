package securevault.comun;

public final class DatosFirmados {
    private DatosFirmados() {
    }

    public static byte[] deOrden(NombreUsuario solicitante, Monto monto,
                                 Beneficiario beneficiario,
                                 Descripcion descripcion, String hashDocumento,
                                 MarcaTiempo marcaTiempo) {
        return Cripto.utf8("SV-ORDEN|v1|" + solicitante.valor()
                + "|" + monto.canonico() + "|" + beneficiario.valor()
                + "|" + descripcion.valor() + "|" + hashDocumento
                + "|" + marcaTiempo.milisegundos());
    }

    public static byte[] deDecision(IdOrden idOrden, Decision decision,
                                    NombreUsuario autorizador,
                                    String huellaFirmaSolicitante,
                                    MarcaTiempo marcaTiempo) {
        return Cripto.utf8("SV-DECISION|v1|" + idOrden.valor()
                + "|" + decision.name() + "|" + autorizador.valor()
                + "|" + huellaFirmaSolicitante
                + "|" + marcaTiempo.milisegundos());
    }
}
