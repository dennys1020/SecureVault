package securevault.consola.herramientas;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLSocket;

import securevault.comun.AccionPermitida;
import securevault.comun.CampoMensaje;
import securevault.comun.CanalCliente;
import securevault.comun.CanalTlsComun;
import securevault.comun.CertificadoProxyValidador;
import securevault.comun.ContextoSesion;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.TransporteTramasComun;
import securevault.comun.VariablesEntornoComun;
import securevault.consola.ConfiguracionProxy;

public final class ClienteDePruebaProxy implements AutoCloseable {

    private static final Logger REGISTRADOR = Logger.getLogger(ClienteDePruebaProxy.class.getName());
    private static final String PRUEBA_LOGIN = "login";
    private static final String PRUEBA_ACCION_PROHIBIDA = "accion-no-permitida";
    private static final String USO = "Uso: ProxyTestClient login <usuario> | accion-no-permitida";
    private static final int INDICE_PRUEBA = 0;
    private static final int INDICE_USUARIO = 1;
    private static final int CANTIDAD_ARGUMENTOS_LOGIN = 2;
    private static final String VARIABLE_DIRECCION = "SV_PROXY_DIRECCION";
    private static final String DIRECCION_PREDETERMINADA = "127.0.0.1";
    private static final String VARIABLE_CERTIFICADO_CA = "SV_CA_CERTIFICADO";
    private static final String VARIABLE_CONTRASENA = "SV_PRUEBA_CONTRASENA";
    private static final String RESPUESTA_CODIGO = "SOLICITAR_CODIGO_ACCESO: {0} {1}";
    private static final String PEDIR_CODIGO = "Escribe el código que llegó al correo y presiona Enter:";
    private static final String CODIGO_NO_LEIDO = "No se leyó el código desde la consola";
    private static final String SIN_VALOR = "-";
    private static final String ACCION_DESCONOCIDA = "BORRAR_TODO";
    private static final String CERTIFICADO_VALIDO = "Canal TLS establecido; certificado del proxy validado contra la CA";
    private static final String RESPUESTA_LOGIN = "LOGIN: {0} {1}";
    private static final String RESPUESTA_LOGOUT = "LOGOUT: {0} {1}";
    private static final String PROXY_CERRO_CONEXION =
            "El proxy cerró la conexión sin responder (acción fuera de la lista blanca)";
    private static final String PROXY_RESPONDIO = "FALLA: el proxy reenvió una acción que no está en la lista blanca";

    private final Socket socket;
    private final InputStream entrada;
    private final OutputStream salida;
    private CanalCliente canal;

    private ClienteDePruebaProxy(Socket socket) throws IOException {
        this.socket = socket;
        this.entrada = new BufferedInputStream(socket.getInputStream());
        this.salida = new BufferedOutputStream(socket.getOutputStream());
    }

    public static void main(String[] argumentos) throws Exception {
        RegistroOperacionesComun.habilitarSalidaConsola();
        String nombrePrueba = argumentos.length > INDICE_PRUEBA ? argumentos[INDICE_PRUEBA] : SIN_VALOR;
        try (ClienteDePruebaProxy cliente = conectar()) {
            if (PRUEBA_LOGIN.equals(nombrePrueba) && argumentos.length == CANTIDAD_ARGUMENTOS_LOGIN) {
                cliente.iniciarYCerrarSesion(argumentos[INDICE_USUARIO]);
            } else if (PRUEBA_ACCION_PROHIBIDA.equals(nombrePrueba)) {
                cliente.enviarAccionProhibida();
            } else {
                REGISTRADOR.log(Level.INFO, USO);
            }
        }
    }

    static X509Certificate leerCertificadoCa() throws IOException {
        try (InputStream archivoCa =
                new FileInputStream(VariablesEntornoComun.getRequerida(VARIABLE_CERTIFICADO_CA))) {
            return CertificadoProxyValidador.leerCertificado(archivoCa);
        }
    }

    static SSLSocket abrirSocketTls(X509Certificate certificadoCa) throws IOException {
        String direccion = VariablesEntornoComun.getOpcional(VARIABLE_DIRECCION, DIRECCION_PREDETERMINADA);
        int puerto = VariablesEntornoComun.getEnteroOpcional(ConfiguracionProxy.VARIABLE_PUERTO,
                ConfiguracionProxy.PUERTO_PREDETERMINADO);
        return (SSLSocket) CanalTlsComun.crearFabricaCliente(certificadoCa).createSocket(direccion, puerto);
    }

    static ClienteDePruebaProxy conectar() throws IOException {
        X509Certificate certificadoCa = leerCertificadoCa();
        SSLSocket socket = abrirSocketTls(certificadoCa);
        try {
            PublicKey llavePublicaProxy = CanalTlsComun.negociarConProxy(socket, certificadoCa);
            REGISTRADOR.log(Level.INFO, CERTIFICADO_VALIDO);
            ClienteDePruebaProxy cliente = new ClienteDePruebaProxy(socket);
            cliente.canal = new CanalCliente(llavePublicaProxy);
            return cliente;
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
    }

    static Mensaje construirPeticion(AccionPermitida accion) {
        return new Mensaje().poner(CampoMensaje.ACCION, accion.getCodigo());
    }

    Mensaje enviar(Mensaje peticion) throws IOException {
        try (ContextoSesion contexto = ContextoSesion.crearNuevo()) {
            TransporteTramasComun.escribir(salida,
                    canal.sellarPeticion(peticion, contexto, System.currentTimeMillis()));
            byte[] tramaRespuesta = TransporteTramasComun.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            return CanalCliente.abrirRespuesta(tramaRespuesta, contexto);
        } finally {
            peticion.limpiar();
        }
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }

    private void iniciarYCerrarSesion(String nombreUsuario) throws IOException {
        Mensaje peticionCodigo = construirPeticion(AccionPermitida.SOLICITAR_CODIGO_ACCESO)
                .poner(CampoMensaje.USUARIO, nombreUsuario)
                .poner(CampoMensaje.CONTRASENA, VariablesEntornoComun.getRequerida(VARIABLE_CONTRASENA));
        REGISTRADOR.log(Level.INFO, RESPUESTA_CODIGO, resumir(enviar(peticionCodigo)));
        Mensaje peticionLogin = construirPeticion(AccionPermitida.LOGIN).poner(CampoMensaje.USUARIO, nombreUsuario)
                .poner(CampoMensaje.PIN, leerCodigo());
        Mensaje respuestaLogin = enviar(peticionLogin);
        REGISTRADOR.log(Level.INFO, RESPUESTA_LOGIN, resumir(respuestaLogin));
        if (respuestaLogin.contiene(CampoMensaje.TOKEN)) {
            Mensaje peticionLogout = construirPeticion(AccionPermitida.LOGOUT)
                    .poner(CampoMensaje.TOKEN, respuestaLogin.getTexto(CampoMensaje.TOKEN));
            REGISTRADOR.log(Level.INFO, RESPUESTA_LOGOUT, resumir(enviar(peticionLogout)));
        }
    }

    private static String leerCodigo() throws IOException {
        REGISTRADOR.log(Level.INFO, PEDIR_CODIGO);
        String codigo = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        if (codigo == null) {
            throw new IOException(CODIGO_NO_LEIDO);
        }
        return codigo.trim();
    }

    private void enviarAccionProhibida() throws IOException {
        try {
            enviar(new Mensaje().poner(CampoMensaje.ACCION, ACCION_DESCONOCIDA));
            REGISTRADOR.log(Level.WARNING, PROXY_RESPONDIO);
        } catch (EOFException e) {
            REGISTRADOR.log(Level.INFO, PROXY_CERRO_CONEXION);
        }
    }

    private static Object[] resumir(Mensaje respuesta) {
        String detalle = respuesta.getTextoOPredeterminado(CampoMensaje.ROL,
                respuesta.getTextoOPredeterminado(CampoMensaje.MENSAJE, SIN_VALOR));
        return new Object[] {respuesta.getTexto(CampoMensaje.ESTADO), detalle};
    }
}
