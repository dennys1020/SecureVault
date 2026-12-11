package securevault.nucleo.herramientas;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.AccionPermitida;
import securevault.comun.Beneficiario;
import securevault.comun.CampoMensaje;
import securevault.comun.CanalSeguroProxy;
import securevault.comun.CriptoComun;
import securevault.comun.DatosFirmaDecision;
import securevault.comun.DatosFirmaOrden;
import securevault.comun.DatosFirmadosComun;
import securevault.comun.Decision;
import securevault.comun.Descripcion;
import securevault.comun.FirmaRsaComun;
import securevault.comun.IdOrden;
import securevault.comun.MarcaTiempo;
import securevault.comun.Mensaje;
import securevault.comun.Monto;
import securevault.comun.NombreUsuario;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.TransporteTramasComun;
import securevault.comun.VariablesEntornoComun;
import securevault.nucleo.ConfiguracionServidor;

public final class ClienteDePrueba {

    private static final Logger REGISTRADOR = Logger.getLogger(ClienteDePrueba.class.getName());
    private static final String CONTRASENA_DEMO = "SecureVault#2026";
    private static final String PEDIR_CODIGO = "Escribe el código que llegó al correo de {0} ({1}) y presiona Enter:";
    private static final String CODIGO_NO_LEIDO = "No se leyó el código desde la consola";
    private static final String VARIABLE_ID_LLAVE_ACCESO = "SV_ACCESS_KEY_ID";
    private static final String VARIABLE_PSK = "SV_PSK";
    private static final int BYTES_MIN_PSK = 1;
    private static final int INDICE_PRUEBA = 0;
    private static final String PRUEBA_ESCENARIO = "escenario";
    private static final String PRUEBA_TOKEN_ALTERADO = "token-alterado";
    private static final String PRUEBA_FIRMA_ALTERADA = "firma-alterada";
    private static final String PRUEBA_HMAC_ALTERADO = "hmac-alterado";
    private static final String PRUEBA_AUDITORIA = "auditar";
    private static final String PRUEBA_DESCONOCIDA = "Prueba desconocida: {0}";
    private static final String OPERADOR = "operador1";
    private static final String AUTORIZADOR = "autorizador1";
    private static final String AUDITOR = "auditor1";
    private static final String IP_LOCAL = "127.0.0.1";
    private static final String MONTO_FIRMADO = "1500.00";
    private static final String MONTO_ALTERADO = "9500.00";
    private static final String BENEFICIARIO = "Proveedora del Golfo SA";
    private static final String DESCRIPCION = "Pago de factura de insumos";
    private static final String PREFIJO_DOCUMENTO = "Factura de prueba ";
    private static final String DIRECTORIO_LLAVES = "llaves-prueba";
    private static final String EXTENSION_ARCHIVO_LLAVE = ".pkcs8";
    private static final String ALGORITMO_LLAVE = "RSA";
    private static final int BITS_LLAVE = 2048;
    private static final int DESPLAZAMIENTO_BYTE_ALTERADO = 3;
    private static final int BIT_INVERTIDO = 0x01;
    private static final String VACIO = "";
    private static final String ESTADO_DESCONOCIDO = "?";
    private static final String ETIQUETA_TOTAL = " total=";
    private static final String ETIQUETA_INTEGRA = " integra=";
    private static final String FORMATO_RESULTADO = "{0}: {1} {2}{3}{4}{5}{6}";
    private static final String ORDEN_CREADA = "Orden creada: {0}";
    private static final String RESULTADO_FIRMA_SERVIDOR = "Firma del solicitante según el servidor: {0}";
    private static final String FIRMADO_Y_ENVIADO = "Firmado 1500.00, enviado 9500.00:";
    private static final String HMAC_RECHAZADO = "El servidor cerró la conexión sin responder (HMAC rechazado)";
    private static final String HMAC_ACEPTADO = "ERROR: el servidor respondió a una trama alterada";
    private static final String SERVIDOR_CERRADO = "El servidor cerró la conexión";

    private final String host;
    private final int puerto;
    private final CanalSeguroProxy canalProxy;

    private ClienteDePrueba(String host, int puerto, CanalSeguroProxy canalProxy) {
        this.host = host;
        this.puerto = puerto;
        this.canalProxy = canalProxy;
    }

    public static void main(String[] argumentos) throws Exception {
        RegistroOperacionesComun.habilitarSalidaConsola();
        String host = VariablesEntornoComun.getOpcional(ConfiguracionServidor.VARIABLE_HOST,
                ConfiguracionServidor.HOST_PREDETERMINADO);
        int puerto = VariablesEntornoComun.getEnteroOpcional(ConfiguracionServidor.VARIABLE_PUERTO,
                ConfiguracionServidor.PUERTO_PREDETERMINADO);
        CanalSeguroProxy canal = new CanalSeguroProxy(VariablesEntornoComun.getRequerida(VARIABLE_ID_LLAVE_ACCESO),
                VariablesEntornoComun.getLlaveConLongitudMinima(VARIABLE_PSK, BYTES_MIN_PSK));
        ClienteDePrueba cliente = new ClienteDePrueba(host, puerto, canal);
        String nombrePrueba = argumentos.length == 0 ? PRUEBA_ESCENARIO : argumentos[INDICE_PRUEBA];
        switch (nombrePrueba) {
            case PRUEBA_ESCENARIO:
                cliente.ejecutarEscenario();
                break;
            case PRUEBA_TOKEN_ALTERADO:
                cliente.enviarTokenAlterado();
                break;
            case PRUEBA_FIRMA_ALTERADA:
                cliente.enviarFirmaAlterada();
                break;
            case PRUEBA_HMAC_ALTERADO:
                cliente.enviarHmacAlterado();
                break;
            case PRUEBA_AUDITORIA:
                cliente.auditarBitacora();
                break;
            default:
                REGISTRADOR.log(Level.WARNING, PRUEBA_DESCONOCIDA, nombrePrueba);
                break;
        }
    }

    private void ejecutarEscenario() throws IOException, GeneralSecurityException {
        String tokenOperador = iniciarSesion(OPERADOR);
        PrivateKey llaveOperador = asegurarLlave(OPERADOR, tokenOperador);
        String idOrden = crearOrden(tokenOperador, llaveOperador, false);
        REGISTRADOR.log(Level.INFO, ORDEN_CREADA, idOrden);

        String tokenAutorizador = iniciarSesion(AUTORIZADOR);
        PrivateKey llaveAutorizador = asegurarLlave(AUTORIZADOR, tokenAutorizador);
        registrarResultado("Pendientes",
                enviar(construirPeticion(AccionPermitida.LISTAR_PENDIENTES, tokenAutorizador)));
        Mensaje orden = enviar(construirPeticion(AccionPermitida.OBTENER_ORDEN, tokenAutorizador)
                .poner(CampoMensaje.ID_ORDEN, idOrden));
        REGISTRADOR.log(Level.INFO, RESULTADO_FIRMA_SERVIDOR, orden.getTexto(CampoMensaje.ES_FIRMA_VALIDA));
        aprobarOrden(tokenAutorizador, llaveAutorizador, orden);

        auditarBitacora();
        enviar(construirPeticion(AccionPermitida.LOGOUT, tokenOperador));
        registrarResultado("Token después de LOGOUT (debe rechazarse)",
                enviar(construirPeticion(AccionPermitida.LISTAR_MIS_ORDENES, tokenOperador)));
    }

    private void aprobarOrden(String token, PrivateKey llavePrivada, Mensaje orden)
            throws IOException, GeneralSecurityException {
        String idOrden = orden.getTexto(CampoMensaje.ID);
        long ahora = System.currentTimeMillis();
        DatosFirmaDecision decisionFirmada = new DatosFirmaDecision();
        decisionFirmada.setIdOrden(new IdOrden(idOrden));
        decisionFirmada.setDecision(Decision.APROBADA);
        decisionFirmada.setAutorizador(new NombreUsuario(AUTORIZADOR));
        decisionFirmada.setHuellaFirmaSolicitante(
                CriptoComun.sha256Hex(CriptoComun.desdeBase64(orden.getTexto(CampoMensaje.FIRMA))));
        decisionFirmada.setMarcaTiempo(MarcaTiempo.desdeMilisegundosAlmacenados(ahora));
        byte[] firma = FirmaRsaComun.firmar(llavePrivada, DatosFirmadosComun.paraDecision(decisionFirmada));
        Mensaje respuestaCodigo = enviar(construirPeticion(AccionPermitida.SOLICITAR_CODIGO_DECISION, token));
        registrarResultado("Código de decisión", respuestaCodigo);
        registrarResultado("Decisión", enviar(construirPeticion(AccionPermitida.DECIDIR_ORDEN, token)
                .poner(CampoMensaje.ID_ORDEN, idOrden)
                .poner(CampoMensaje.DECISION, Decision.APROBADA.getCodigo())
                .poner(CampoMensaje.PIN, leerCodigo(AUTORIZADOR, respuestaCodigo))
                .poner(CampoMensaje.MARCA_TIEMPO, ahora)
                .poner(CampoMensaje.FIRMA, CriptoComun.aBase64(firma))));
    }

    private void enviarTokenAlterado() throws IOException {
        String token = iniciarSesion(OPERADOR);
        registrarResultado("Token original", enviar(construirPeticion(AccionPermitida.LISTAR_MIS_ORDENES, token)));
        String tokenAlterado = PruebasSinBaseDeDatos.alterarCarga(token);
        registrarResultado("Token con un bit alterado",
                enviar(construirPeticion(AccionPermitida.LISTAR_MIS_ORDENES, tokenAlterado)));
    }

    private void enviarFirmaAlterada() throws IOException, GeneralSecurityException {
        String token = iniciarSesion(OPERADOR);
        PrivateKey llavePrivada = asegurarLlave(OPERADOR, token);
        REGISTRADOR.log(Level.INFO, FIRMADO_Y_ENVIADO);
        crearOrden(token, llavePrivada, true);
    }

    private void enviarHmacAlterado() throws IOException {
        byte[] trama = canalProxy.sellar(new Mensaje().poner(CampoMensaje.ACCION, AccionPermitida.LOGIN.getCodigo())
                .poner(CampoMensaje.USUARIO, OPERADOR), System.currentTimeMillis());
        trama[trama.length - DESPLAZAMIENTO_BYTE_ALTERADO] ^= BIT_INVERTIDO;
        try (Socket socket = new Socket(host, puerto)) {
            TransporteTramasComun.escribir(socket.getOutputStream(), trama);
            byte[] respuesta = CanalSeguroProxy.leerTrama(new BufferedInputStream(socket.getInputStream()));
            REGISTRADOR.log(Level.INFO, respuesta == null ? HMAC_RECHAZADO : HMAC_ACEPTADO);
        }
    }

    private void auditarBitacora() throws IOException {
        String token = iniciarSesion(AUDITOR);
        registrarResultado("Auditoría", enviar(construirPeticion(AccionPermitida.AUDITAR_BITACORA, token)));
    }

    private String crearOrden(String token, PrivateKey llavePrivada, boolean esMontoAlterado)
            throws IOException, GeneralSecurityException {
        long ahora = System.currentTimeMillis();
        byte[] documento = (PREFIJO_DOCUMENTO + ahora).getBytes(StandardCharsets.UTF_8);
        DatosFirmaOrden ordenFirmada = new DatosFirmaOrden();
        ordenFirmada.setSolicitante(new NombreUsuario(OPERADOR));
        ordenFirmada.setMonto(new Monto(MONTO_FIRMADO));
        ordenFirmada.setBeneficiario(new Beneficiario(BENEFICIARIO));
        ordenFirmada.setDescripcion(new Descripcion(DESCRIPCION));
        ordenFirmada.setHashDocumento(CriptoComun.sha256Hex(documento));
        ordenFirmada.setMarcaTiempo(MarcaTiempo.desdeMilisegundosAlmacenados(ahora));
        byte[] firma = FirmaRsaComun.firmar(llavePrivada, DatosFirmadosComun.paraOrden(ordenFirmada));
        String montoEnviado = esMontoAlterado ? MONTO_ALTERADO : MONTO_FIRMADO;
        Mensaje respuesta = enviar(construirPeticion(AccionPermitida.CREAR_ORDEN, token)
                .poner(CampoMensaje.MONTO, montoEnviado)
                .poner(CampoMensaje.BENEFICIARIO, BENEFICIARIO)
                .poner(CampoMensaje.DESCRIPCION, DESCRIPCION)
                .ponerBytes(CampoMensaje.DOCUMENTO, documento)
                .poner(CampoMensaje.MARCA_TIEMPO, ahora)
                .poner(CampoMensaje.FIRMA, CriptoComun.aBase64(firma)));
        registrarResultado("Crear orden", respuesta);
        return respuesta.getTextoOPredeterminado(CampoMensaje.ID_ORDEN, VACIO);
    }

    private String iniciarSesion(String nombreUsuario) throws IOException {
        Mensaje respuestaCodigo = enviar(new Mensaje()
                .poner(CampoMensaje.ACCION, AccionPermitida.SOLICITAR_CODIGO_ACCESO.getCodigo())
                .poner(CampoMensaje.IP_CLIENTE, IP_LOCAL)
                .poner(CampoMensaje.USUARIO, nombreUsuario)
                .poner(CampoMensaje.CONTRASENA, CONTRASENA_DEMO));
        registrarResultado("Código de acceso " + nombreUsuario, respuestaCodigo);
        Mensaje respuesta = enviar(new Mensaje().poner(CampoMensaje.ACCION, AccionPermitida.LOGIN.getCodigo())
                .poner(CampoMensaje.IP_CLIENTE, IP_LOCAL)
                .poner(CampoMensaje.USUARIO, nombreUsuario)
                .poner(CampoMensaje.PIN, leerCodigo(nombreUsuario, respuestaCodigo)));
        registrarResultado("Login " + nombreUsuario, respuesta);
        return respuesta.getTexto(CampoMensaje.TOKEN);
    }

    private static String leerCodigo(String nombreUsuario, Mensaje respuestaCodigo) throws IOException {
        REGISTRADOR.log(Level.INFO, PEDIR_CODIGO, new Object[] {nombreUsuario,
                respuestaCodigo.getTextoOPredeterminado(CampoMensaje.CORREO_DESTINO, VACIO)});
        BufferedReader lector = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String codigo = lector.readLine();
        if (codigo == null) {
            throw new IOException(CODIGO_NO_LEIDO);
        }
        return codigo.trim();
    }

    private PrivateKey asegurarLlave(String nombreUsuario, String token) throws IOException, GeneralSecurityException {
        File archivoLlave = new File(DIRECTORIO_LLAVES, nombreUsuario + EXTENSION_ARCHIVO_LLAVE);
        PrivateKey llavePrivada;
        if (archivoLlave.exists()) {
            byte[] pkcs8 = CriptoComun.desdeBase64(new String(Files.readAllBytes(archivoLlave.toPath()),
                    StandardCharsets.US_ASCII));
            llavePrivada = KeyFactory.getInstance(ALGORITMO_LLAVE).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } else {
            KeyPairGenerator generadorParLlaves = KeyPairGenerator.getInstance(ALGORITMO_LLAVE);
            generadorParLlaves.initialize(BITS_LLAVE);
            KeyPair parLlaves = generadorParLlaves.generateKeyPair();
            Files.createDirectories(archivoLlave.getParentFile().toPath());
            Files.write(archivoLlave.toPath(), CriptoComun.aBase64(parLlaves.getPrivate().getEncoded())
                    .getBytes(StandardCharsets.US_ASCII));
            Mensaje peticionLlave = construirPeticion(AccionPermitida.REGISTRAR_LLAVE, token)
                    .poner(CampoMensaje.LLAVE_PUBLICA, CriptoComun.aBase64(parLlaves.getPublic().getEncoded()));
            registrarResultado("Registrar llave " + nombreUsuario, enviar(peticionLlave));
            llavePrivada = parLlaves.getPrivate();
        }
        return llavePrivada;
    }

    private Mensaje enviar(Mensaje peticion) throws IOException {
        try (Socket socket = new Socket(host, puerto)) {
            OutputStream salida = socket.getOutputStream();
            TransporteTramasComun.escribir(salida, canalProxy.sellar(peticion, System.currentTimeMillis()));
            InputStream entrada = new BufferedInputStream(socket.getInputStream());
            byte[] tramaRespuesta = CanalSeguroProxy.leerTrama(entrada);
            Mensaje respuesta = Mensaje.error(SERVIDOR_CERRADO);
            if (tramaRespuesta != null) {
                respuesta = canalProxy.abrir(tramaRespuesta, System.currentTimeMillis());
            }
            return respuesta;
        }
    }

    private static Mensaje construirPeticion(AccionPermitida accion, String token) {
        return new Mensaje().poner(CampoMensaje.ACCION, accion.getCodigo())
                .poner(CampoMensaje.TOKEN, token)
                .poner(CampoMensaje.IP_CLIENTE, IP_LOCAL);
    }

    private static void registrarResultado(String titulo, Mensaje respuesta) {
        String total = VACIO;
        if (respuesta.contiene(CampoMensaje.TOTAL)) {
            total = ETIQUETA_TOTAL + respuesta.getTexto(CampoMensaje.TOTAL);
        }
        String integra = VACIO;
        if (respuesta.contiene(CampoMensaje.ES_INTEGRA)) {
            integra = ETIQUETA_INTEGRA + respuesta.getTexto(CampoMensaje.ES_INTEGRA);
        }
        REGISTRADOR.log(Level.INFO, FORMATO_RESULTADO, new Object[] {titulo,
                respuesta.getTextoOPredeterminado(CampoMensaje.ESTADO, ESTADO_DESCONOCIDO),
                respuesta.getTextoOPredeterminado(CampoMensaje.MENSAJE, VACIO),
                respuesta.getTextoOPredeterminado(CampoMensaje.ALERTA, VACIO),
                respuesta.getTextoOPredeterminado(CampoMensaje.ESTADO_ORDEN, VACIO), total, integra});
    }
}
