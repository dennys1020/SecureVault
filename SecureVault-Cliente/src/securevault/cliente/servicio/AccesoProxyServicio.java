package securevault.cliente.servicio;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.logging.Logger;

import javax.net.ssl.SSLSocket;

import securevault.comun.AccionPermitida;
import securevault.comun.CampoMensaje;
import securevault.comun.CanalCliente;
import securevault.comun.CanalTlsComun;
import securevault.comun.CertificadoProxyValidador;
import securevault.comun.ContextoSesion;
import securevault.comun.CriptoComun;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.Rol;
import securevault.comun.TransporteTramasComun;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.VariablesEntornoComun;
import securevault.comun.ViolacionSeguridadExcepcion;

public final class AccesoProxyServicio {

    private static final Logger REGISTRADOR = Logger.getLogger(AccesoProxyServicio.class.getName());
    private static final String VARIABLE_HOST_PROXY = "SV_PROXY_HOST";
    private static final String HOST_PREDETERMINADO = "127.0.0.1";
    private static final String VARIABLE_PUERTO_PROXY = "SV_PROXY_PUERTO";
    private static final int PUERTO_PREDETERMINADO = 8443;
    private static final int PUERTO_MINIMO = 1;
    private static final int PUERTO_MAXIMO = 65535;
    private static final String VARIABLE_CERTIFICADO_CA = "SV_CLIENTE_CA";
    private static final String CERTIFICADO_CA_PREDETERMINADO = "ca.cer";
    private static final int TIEMPO_CONEXION_MILISEGUNDOS = 5000;
    private static final int TIEMPO_LECTURA_MILISEGUNDOS = 10000;
    private static final char CARACTER_NULO = '\0';
    private static final byte BYTE_CERO = 0;
    private static final String VACIO = "";
    private static final String CORREO_REGISTRADO = "tu correo registrado";
    private static final String ACCION_RECHAZADA = "El servidor rechazó la acción.";
    private static final String RESPUESTA_INVALIDA = "Respuesta inválida";
    private static final String CA_ILEGIBLE = "No se pudo abrir el certificado de la CA. Configura SV_CLIENTE_CA.";
    private static final String PUERTO_FUERA_DE_RANGO = "SV_PROXY_PUERTO debe estar entre 1 y 65535.";

    private AccesoProxyServicio() {
    }

    /** Primer paso del acceso: envía usuario y contraseña; el servidor manda un código al correo del usuario. */
    public static String solicitarCodigoAcceso(String nombreUsuario, char[] contrasena) throws IOException {
        Mensaje peticion = new Mensaje().poner(CampoMensaje.USUARIO, nombreUsuario);
        try {
            ponerSecreto(peticion, CampoMensaje.CONTRASENA, contrasena);
            Mensaje respuesta = enviar(AccionPermitida.SOLICITAR_CODIGO_ACCESO, peticion);
            try {
                return respuesta.getTextoOPredeterminado(CampoMensaje.CORREO_DESTINO, CORREO_REGISTRADO);
            } finally {
                respuesta.limpiar();
            }
        } finally {
            peticion.limpiar();
            Arrays.fill(contrasena, CARACTER_NULO);
        }
    }

    /** Segundo paso del acceso: canjea el código de seis dígitos recibido por correo por una sesión. */
    public static SesionCliente autenticar(String nombreUsuario, char[] pin) throws IOException {
        Mensaje peticion = new Mensaje().poner(CampoMensaje.USUARIO, nombreUsuario);
        try {
            ponerSecreto(peticion, CampoMensaje.PIN, pin);
            Mensaje respuesta = enviar(AccionPermitida.LOGIN, peticion);
            try {
                SesionCliente sesion = new SesionCliente(nombreUsuario,
                        Rol.desdeCodigo(respuesta.getTexto(CampoMensaje.ROL)), respuesta.getBytes(CampoMensaje.TOKEN));
                sesion.setExpiraEn(Long.parseLong(respuesta.getTexto(CampoMensaje.EXPIRA)));
                sesion.setLlaveRegistrada(CampoMensaje.SI.equals(
                        respuesta.getTexto(CampoMensaje.TIENE_LLAVE_REGISTRADA)));
                return sesion;
            } finally {
                respuesta.limpiar();
            }
        } finally {
            peticion.limpiar();
            Arrays.fill(pin, CARACTER_NULO);
        }
    }

    static Mensaje enviar(AccionPermitida accion, Mensaje peticion) throws IOException {
        try {
            peticion.poner(CampoMensaje.ACCION, accion.getCodigo());
            X509Certificate certificadoCa = leerCertificadoCa();
            try (SSLSocket socket = abrirSocketTls(certificadoCa);
                    ContextoSesion contexto = ContextoSesion.crearNuevo()) {
                CanalCliente canal = new CanalCliente(CanalTlsComun.negociarConProxy(socket, certificadoCa));
                InputStream entrada = new BufferedInputStream(socket.getInputStream());
                byte[] trama = canal.sellarPeticion(peticion, contexto, System.currentTimeMillis());
                peticion.limpiar();
                TransporteTramasComun.escribir(socket.getOutputStream(), trama);
                byte[] tramaRespuesta = TransporteTramasComun.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
                Mensaje respuesta = CanalCliente.abrirRespuesta(tramaRespuesta, contexto);
                if (accion != AccionPermitida.LOGIN) {
                    RegistroOperacionesComun.registrarRespuesta(REGISTRADOR, accion, respuesta);
                }
                return validarRespuesta(respuesta);
            }
        } finally {
            peticion.limpiar();
        }
    }

    static void ponerSecreto(Mensaje mensaje, String campo, char[] secreto) {
        ByteBuffer bytes = StandardCharsets.UTF_8.encode(CharBuffer.wrap(secreto));
        byte[] valor = new byte[bytes.remaining()];
        try {
            bytes.get(valor);
            mensaje.ponerBytes(campo, valor);
        } finally {
            Arrays.fill(valor, BYTE_CERO);
            Arrays.fill(bytes.array(), BYTE_CERO);
            Arrays.fill(secreto, CARACTER_NULO);
        }
    }

    private static Mensaje validarRespuesta(Mensaje respuesta) {
        String estado = respuesta.getTextoOPredeterminado(CampoMensaje.ESTADO, VACIO);
        if (Mensaje.ESTADO_CORRECTO.equals(estado)) {
            return respuesta;
        }
        try {
            if (Mensaje.ESTADO_ERROR.equals(estado)) {
                throw new ValidacionExcepcion(
                        respuesta.getTextoOPredeterminado(CampoMensaje.MENSAJE, ACCION_RECHAZADA));
            }
            throw ViolacionSeguridadExcepcion.conexionRechazada(RESPUESTA_INVALIDA);
        } finally {
            respuesta.limpiar();
        }
    }

    static String huellaCa() throws CertificateEncodingException {
        return CriptoComun.sha256Hex(leerCertificadoCa().getEncoded());
    }

    private static SSLSocket abrirSocketTls(X509Certificate certificadoCa) throws IOException {
        String host = VariablesEntornoComun.getOpcional(VARIABLE_HOST_PROXY, HOST_PREDETERMINADO);
        InetSocketAddress destino = new InetSocketAddress(host, leerPuerto());
        SSLSocket socket = (SSLSocket) CanalTlsComun.crearFabricaCliente(certificadoCa).createSocket();
        try {
            socket.connect(destino, TIEMPO_CONEXION_MILISEGUNDOS);
            socket.setSoTimeout(TIEMPO_LECTURA_MILISEGUNDOS);
        } catch (IOException e) {
            socket.close();
            throw e;
        }
        return socket;
    }

    private static X509Certificate leerCertificadoCa() {
        String ruta = VariablesEntornoComun.getOpcional(VARIABLE_CERTIFICADO_CA, CERTIFICADO_CA_PREDETERMINADO);
        try (InputStream entrada = Files.newInputStream(Paths.get(ruta))) {
            return CertificadoProxyValidador.leerCertificado(entrada);
        } catch (IOException | IllegalArgumentException e) {
            throw new ValidacionExcepcion(CA_ILEGIBLE);
        }
    }

    private static int leerPuerto() {
        int puerto;
        try {
            puerto = VariablesEntornoComun.getEnteroOpcional(VARIABLE_PUERTO_PROXY, PUERTO_PREDETERMINADO);
        } catch (IllegalStateException e) {
            throw new ValidacionExcepcion(e.getMessage());
        }
        if (puerto < PUERTO_MINIMO || puerto > PUERTO_MAXIMO) {
            throw new ValidacionExcepcion(PUERTO_FUERA_DE_RANGO);
        }
        return puerto;
    }
}
