package securevault.core.servicio;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.datos.RegistroBitacora;
import securevault.core.datos.ResultadoAuditoria;
import securevault.core.dominio.ExcepcionValidacion;
import securevault.core.red.Mensaje;

import java.sql.SQLException;
import java.util.List;

/** Funciones del Oficial de Seguridad / Auditor. */
public final class ServicioAuditoria {

    private static final int LIMITE_POR_DEFECTO = 100;
    private static final int LIMITE_MAXIMO = 500;

    private final BitacoraSeguridad bitacora;

    public ServicioAuditoria(BitacoraSeguridad bitacora) {
        this.bitacora = bitacora;
    }

    /** LISTAR_BITACORA: limite opcional (1 a 500). */
    public Mensaje listar(Sesion sesion, Mensaje peticion) throws SQLException {
        int limite = leerLimite(peticion.textoOpcional("limite", Integer.toString(LIMITE_POR_DEFECTO)));
        List<RegistroBitacora> registros = bitacora.listarUltimos(limite);
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "CONSULTAR_BITACORA",
                BitacoraSeguridad.EXITO, registros.size() + " registros", sesion.ip());
        Mensaje respuesta = Mensaje.ok().poner("total", registros.size());
        for (int i = 0; i < registros.size(); i++) {
            RegistroBitacora registro = registros.get(i);
            String prefijo = "registro." + i + ".";
            respuesta.poner(prefijo + "id", registro.id())
                    .poner(prefijo + "fecha", registro.fecha())
                    .poner(prefijo + "usuario", registro.usuario())
                    .poner(prefijo + "accion", registro.accion())
                    .poner(prefijo + "resultado", registro.resultado())
                    .poner(prefijo + "detalle", registro.detalle())
                    .poner(prefijo + "ip", registro.ipOrigen())
                    .poner(prefijo + "hashAnterior", registro.hashAnterior())
                    .poner(prefijo + "hashActual", registro.hashActual());
        }
        return respuesta;
    }

    /** AUDITAR_BITACORA: recalcula la cadena SHA-256 completa. */
    public Mensaje auditar(Sesion sesion) throws SQLException {
        ResultadoAuditoria resultado = bitacora.verificarCadena();
        String detalle = resultado.integra()
                ? "cadena íntegra, " + resultado.registrosRevisados() + " registros"
                : "RUPTURA en el registro " + resultado.idRuptura() + ": " + resultado.motivo();
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "AUDITAR_BITACORA",
                resultado.integra() ? BitacoraSeguridad.EXITO : BitacoraSeguridad.ALERTA, detalle, sesion.ip());
        Mensaje respuesta = Mensaje.ok()
                .poner("integra", resultado.integra() ? "SI" : "NO")
                .poner("registrosRevisados", resultado.registrosRevisados())
                .poner("motivo", resultado.motivo());
        if (!resultado.integra()) {
            respuesta.poner("idRuptura", resultado.idRuptura())
                    .poner("alerta", "ALERTA DE TAMPERING: la cadena SHA-256 se rompe en el registro #"
                            + resultado.idRuptura());
        }
        return respuesta;
    }

    private static int leerLimite(String texto) {
        try {
            int limite = Integer.parseInt(texto);
            if (limite >= 1 && limite <= LIMITE_MAXIMO) {
                return limite;
            }
        } catch (NumberFormatException e) {
            // cae al error de abajo
        }
        throw new ExcepcionValidacion("El límite debe estar entre 1 y 500");
    }
}
