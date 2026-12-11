package securevault.consola;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

import securevault.comun.RegistroOperaciones;

final class RegistroEventos {

    private static final DateTimeFormatter FORMATO_FECHA = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final String SEPARADOR = " | ";
    private static final String TIPO_RECHAZO = "RECHAZO";
    private static final String TIPO_AVISO = "AVISO";

    private RegistroEventos() {
    }

    static void rechazo(String ipCliente, String motivo) {
        escribir(TIPO_RECHAZO, ipCliente + SEPARADOR + motivo);
        RegistroOperaciones.aviso("CONEXION_PROXY", "RECHAZO");
    }

    static void aviso(String texto) {
        escribir(TIPO_AVISO, texto);
        RegistroOperaciones.evento("PROXY", texto);
    }

    private static void escribir(String tipo, String texto) {
        System.out.println(LocalDateTime.now().format(FORMATO_FECHA) + SEPARADOR + tipo + SEPARADOR + texto);
    }
}
