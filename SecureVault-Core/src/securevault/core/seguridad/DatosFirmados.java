package securevault.core.seguridad;

import securevault.comun.Cripto;

import securevault.core.dominio.Beneficiario;
import securevault.core.dominio.Decision;
import securevault.core.dominio.Descripcion;
import securevault.core.dominio.IdOrden;
import securevault.core.dominio.MarcaTiempo;
import securevault.core.dominio.Monto;
import securevault.core.dominio.NombreUsuario;

/**
 * Texto canónico (UTF-8) que firma cada cliente. El cliente JavaFX debe armar EXACTAMENTE la misma cadena.
 * Ningún campo puede contener '|' (las primitivas de dominio lo impiden).
 */
public final class DatosFirmados {

    private DatosFirmados() {
    }

    /** SV-ORDEN|v1|solicitante|monto(2 decimales)|beneficiario|descripcion|sha256Hex(documento)|marcaTiempo */
    public static byte[] deOrden(NombreUsuario solicitante, Monto monto, Beneficiario beneficiario,
                                 Descripcion descripcion, String hashDocumento, MarcaTiempo marcaTiempo) {
        return Cripto.utf8("SV-ORDEN|v1|" + solicitante.valor() + "|" + monto.canonico() + "|" + beneficiario.valor()
                + "|" + descripcion.valor() + "|" + hashDocumento + "|" + marcaTiempo.milisegundos());
    }

    /** SV-DECISION|v1|idOrden|APROBADA o RECHAZADA|autorizador|sha256Hex(firma del solicitante)|marcaTiempo */
    public static byte[] deDecision(IdOrden idOrden, Decision decision, NombreUsuario autorizador,
                                    String huellaFirmaSolicitante, MarcaTiempo marcaTiempo) {
        return Cripto.utf8("SV-DECISION|v1|" + idOrden.valor() + "|" + decision.name() + "|" + autorizador.valor()
                + "|" + huellaFirmaSolicitante + "|" + marcaTiempo.milisegundos());
    }
}
