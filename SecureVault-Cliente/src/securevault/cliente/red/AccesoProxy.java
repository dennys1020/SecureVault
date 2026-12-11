package securevault.cliente.red;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;

import securevault.comun.AccionPermitida;
import securevault.comun.CanalCliente;
import securevault.comun.ContextoSesion;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperaciones;
import securevault.comun.Rol;
import securevault.comun.SaludoProxy;
import securevault.comun.TransporteTramas;
import securevault.comun.ValidadorCertificadoProxy;
import securevault.comun.VariablesEntorno;

public final class AccesoProxy {
    private static final int TIEMPO_CONEXION_MS = 5000;
    private static final int TIEMPO_LECTURA_MS = 10000;
    private static final int TAMANO_MAXIMO_SALUDO = 64 * 1024;

    private AccesoProxy() {
    }

    public static SesionCliente autenticar(String usuario, char[] contrasena,
                                           char[] pin) throws IOException {
        Mensaje peticion = new Mensaje().poner("usuario", usuario);
        try {
            ponerSecreto(peticion, "contrasena", contrasena);
            ponerSecreto(peticion, "pin", pin);
            Mensaje respuesta = enviar(AccionPermitida.LOGIN, peticion);
            try {
                return new SesionCliente(usuario,
                        Rol.desdeTexto(respuesta.texto("rol")),
                        respuesta.bytes("token"),
                        Long.parseLong(respuesta.texto("expira")),
                        "SI".equals(respuesta.texto("llaveRegistrada")));
            } finally {
                respuesta.limpiar();
            }
        } finally {
            peticion.limpiar();
            Arrays.fill(contrasena, '\0');
            Arrays.fill(pin, '\0');
        }
    }

    static Mensaje enviar(AccionPermitida accion, Mensaje peticion)
            throws IOException {
        try {
            peticion.poner(Mensaje.CAMPO_ACCION, accion.name());
            ValidadorCertificadoProxy validador = cargarValidador();
            String host = VariablesEntorno.opcional("SV_PROXY_HOST", "127.0.0.1");
            InetSocketAddress destino = new InetSocketAddress(host, puerto());
            try (Socket socket = new Socket();
                    ContextoSesion contexto = ContextoSesion.nuevo()) {
                socket.connect(destino, TIEMPO_CONEXION_MS);
                socket.setSoTimeout(TIEMPO_LECTURA_MS);
                InputStream entrada = new BufferedInputStream(
                        socket.getInputStream());
                byte[] saludo = TransporteTramas.leer(
                        entrada, TAMANO_MAXIMO_SALUDO);
                byte[] certificado = SaludoProxy.leerCertificado(saludo);
                CanalCliente canal = new CanalCliente(
                        validador.validar(certificado));
                byte[] trama = canal.sellarPeticion(
                        peticion, contexto, System.currentTimeMillis());
                peticion.limpiar();
                TransporteTramas.escribir(socket.getOutputStream(), trama);
                byte[] recibida = TransporteTramas.leer(
                        entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
                Mensaje respuesta = CanalCliente.abrirRespuesta(
                        recibida, contexto);
                if (accion != AccionPermitida.LOGIN) {
                    RegistroOperaciones.respuesta(accion, respuesta);
                }
                return validarRespuesta(respuesta);
            }
        } finally {
            peticion.limpiar();
        }
    }

    private static Mensaje validarRespuesta(Mensaje respuesta) {
        String estado = respuesta.textoOpcional(Mensaje.CAMPO_ESTADO, "");
        if (Mensaje.ESTADO_OK.equals(estado)) {
            return respuesta;
        }
        try {
            if (Mensaje.ESTADO_ERROR.equals(estado)) {
                throw new ExcepcionValidacion(respuesta.textoOpcional(
                        Mensaje.CAMPO_MENSAJE, "El servidor rechazó la acción."));
            }
            throw ExcepcionSeguridad.conexionRechazada("Respuesta inválida");
        } finally {
            respuesta.limpiar();
        }
    }

    private static ValidadorCertificadoProxy cargarValidador() {
        String ruta = VariablesEntorno.opcional("SV_CLIENTE_CA", "ca.cer");
        try (InputStream entrada = Files.newInputStream(Paths.get(ruta))) {
            return new ValidadorCertificadoProxy(ValidadorCertificadoProxy.leerCertificado(entrada));
        } catch (IOException | IllegalArgumentException e) {
            throw new ExcepcionValidacion("No se pudo abrir el certificado de la CA. Configura SV_CLIENTE_CA.");
        }
    }

    static void ponerSecreto(Mensaje mensaje, String campo, char[] secreto) {
        ByteBuffer bytes = StandardCharsets.UTF_8.encode(CharBuffer.wrap(secreto));
        byte[] valor = new byte[bytes.remaining()];
        try {
            bytes.get(valor);
            mensaje.ponerBytes(campo, valor);
        } finally {
            Arrays.fill(valor, (byte) 0);
            Arrays.fill(bytes.array(), (byte) 0);
            Arrays.fill(secreto, '\0');
        }
    }

    private static int puerto() {
        int valor;
        try {
            valor = VariablesEntorno.enteroOpcional("SV_PROXY_PUERTO", 8443);
        } catch (IllegalStateException e) {
            throw new ExcepcionValidacion(e.getMessage());
        }
        if (valor < 1 || valor > 65535) {
            throw new ExcepcionValidacion(
                    "SV_PROXY_PUERTO debe estar entre 1 y 65535.");
        }
        return valor;
    }
}
