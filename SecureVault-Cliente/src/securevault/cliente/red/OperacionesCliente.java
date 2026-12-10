package securevault.cliente.red;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import securevault.cliente.seguridad.AlmacenLlavesLocal;
import securevault.comun.AccionPermitida;
import securevault.comun.Cripto;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.Mensaje;

public final class OperacionesCliente {
    private static final int MAXIMO_DOCUMENTO = 512 * 1024;
    private static final BigDecimal MONTO_MAXIMO = new BigDecimal("10000000");
    private final SesionCliente sesion;

    public OperacionesCliente(SesionCliente sesion) {
        this.sesion = sesion;
    }

    public void registrarLlave(Path archivo, String alias, char[] clave)
            throws IOException, GeneralSecurityException {
        String publica = Cripto.b64(AlmacenLlavesLocal.obtenerCertificado(
                archivo, clave, alias).getPublicKey().getEncoded());
        sesion.solicitar(AccionPermitida.REGISTRAR_LLAVE,
                new Mensaje().poner("llavePublica", publica)).limpiar();
        sesion.marcarLlaveRegistrada();
    }

    public String crearOrden(String monto, String beneficiario,
                             String descripcion, Path respaldo, Path almacen,
                             String alias, char[] clave)
            throws IOException, GeneralSecurityException {
        byte[] documento = null;
        try {
            String canonico = normalizarMonto(monto);
            if (!beneficiario.matches("[\\p{L}\\p{N} .,'&-]{3,120}")) {
                throw new ExcepcionValidacion("Beneficiario inválido.");
            }
            if (!descripcion.matches("[^|\\p{Cntrl}]{5,500}")) {
                throw new ExcepcionValidacion("Descripción inválida.");
            }
            documento = leerDocumento(respaldo);
            long marca = System.currentTimeMillis();
            byte[] datos = datosOrden(sesion.getUsuario(), canonico,
                    beneficiario, descripcion, Cripto.sha256Hex(documento),
                    Long.toString(marca));
            byte[] firma = AlmacenLlavesLocal.firmarOrden(
                    almacen, clave, alias, datos);
            Mensaje respuesta = sesion.solicitar(AccionPermitida.CREAR_ORDEN,
                    new Mensaje().poner("monto", canonico)
                            .poner("beneficiario", beneficiario)
                            .poner("descripcion", descripcion)
                            .ponerBytes("documento", documento)
                            .poner("marcaTiempo", marca)
                            .poner("firma", Cripto.b64(firma)));
            try {
                return respuesta.texto("idOrden");
            } finally {
                respuesta.limpiar();
            }
        } finally {
            Arrays.fill(clave, '\0');
            if (documento != null) {
                Arrays.fill(documento, (byte) 0);
            }
        }
    }

    public List<Fila> listarOrdenes(boolean pendientes) throws IOException {
        AccionPermitida accion = pendientes ? AccionPermitida.LISTAR_PENDIENTES
                : AccionPermitida.LISTAR_MIS_ORDENES;
        Mensaje respuesta = sesion.solicitar(accion, new Mensaje());
        try {
            List<Fila> filas = new ArrayList<>();
            int total = Integer.parseInt(respuesta.texto("total"));
            for (int i = 0; i < total; i++) {
                String prefijo = "orden." + i + ".";
                String id = respuesta.texto(prefijo + "id");
                String estado = respuesta.texto(prefijo + "estado");
                String titulo = "#" + id + " · " + estado + " · "
                        + respuesta.texto(prefijo + "beneficiario");
                String detalle = campos(respuesta, prefijo,
                        "Solicitante", "solicitante", "Monto", "monto",
                        "Beneficiario", "beneficiario", "Descripción",
                        "descripcion", "Estado", "estado", "Creación",
                        "fechaCreacion", "Autorizador", "autorizador",
                        "Fecha de decisión", "fechaDecision");
                filas.add(new Fila(id, titulo, detalle));
            }
            return filas;
        } finally {
            respuesta.limpiar();
        }
    }

    public OrdenRevisada revisarOrden(String id)
            throws IOException, GeneralSecurityException {
        Mensaje respuesta = sesion.solicitar(AccionPermitida.OBTENER_ORDEN,
                new Mensaje().poner("idOrden", id));
        try {
            if (!id.equals(respuesta.texto("id"))) {
                throw new ExcepcionValidacion("La orden recibida no coincide.");
            }
            byte[] firma = Cripto.desdeB64(respuesta.texto("firma"));
            boolean valida = "SI".equals(respuesta.texto("firmaValida"))
                    && verificarFirma(respuesta, firma);
            boolean pendiente = "PENDIENTE".equals(
                    respuesta.texto("estadoOrden"));
            boolean propia = sesion.getUsuario().equals(
                    respuesta.texto("solicitante"));
            String detalle = campos(respuesta, "",
                    "Solicitante", "solicitante", "Monto", "monto",
                    "Beneficiario", "beneficiario", "Descripción", "descripcion",
                    "Estado", "estadoOrden", "Creación", "fechaCreacion",
                    "SHA-256 del respaldo", "hashDocumento");
            detalle += "\nFirma del solicitante: "
                    + (valida ? "Válida" : "Inválida");
            return new OrdenRevisada(id, detalle, valida && pendiente && !propia,
                    Cripto.sha256Hex(firma));
        } finally {
            respuesta.limpiar();
        }
    }

    public String decidir(OrdenRevisada orden, boolean aprobar, Path almacen,
                          String alias, char[] clave, char[] pin)
            throws IOException, GeneralSecurityException {
        Mensaje peticion = new Mensaje();
        try {
            if (!orden.puedeDecidir()) {
                throw new ExcepcionValidacion("La orden no admite una decisión.");
            }
            String decision = aprobar ? "APROBADA" : "RECHAZADA";
            long marca = System.currentTimeMillis();
            byte[] datos = Cripto.utf8(String.join("|", "SV-DECISION", "v1",
                    orden.id, decision, sesion.getUsuario(), orden.huellaFirma,
                    Long.toString(marca)));
            byte[] firma = AlmacenLlavesLocal.firmarOrden(
                    almacen, clave, alias, datos);
            peticion.poner("idOrden", orden.id).poner("decision", decision)
                    .poner("marcaTiempo", marca).poner("firma", Cripto.b64(firma));
            AccesoProxy.ponerSecreto(peticion, "pin", pin);
            Mensaje respuesta = sesion.solicitar(
                    AccionPermitida.DECIDIR_ORDEN, peticion);
            try {
                return respuesta.texto("estadoOrden");
            } finally {
                respuesta.limpiar();
            }
        } finally {
            peticion.limpiar();
            Arrays.fill(clave, '\0');
            Arrays.fill(pin, '\0');
        }
    }

    public List<Fila> listarBitacora(int limite) throws IOException {
        Mensaje respuesta = sesion.solicitar(AccionPermitida.LISTAR_BITACORA,
                new Mensaje().poner("limite", limite));
        try {
            List<Fila> filas = new ArrayList<>();
            int total = Integer.parseInt(respuesta.texto("total"));
            for (int i = 0; i < total; i++) {
                String prefijo = "registro." + i + ".";
                String id = respuesta.texto(prefijo + "id");
                String titulo = "#" + id + " · "
                        + respuesta.texto(prefijo + "accion") + " · "
                        + respuesta.texto(prefijo + "resultado");
                String detalle = campos(respuesta, prefijo,
                        "Fecha", "fecha", "Usuario", "usuario", "Acción",
                        "accion", "Resultado", "resultado", "Detalle", "detalle",
                        "IP", "ip", "Hash anterior", "hashAnterior",
                        "Hash actual", "hashActual");
                filas.add(new Fila(id, titulo, detalle));
            }
            return filas;
        } finally {
            respuesta.limpiar();
        }
    }

    public String auditarBitacora() throws IOException {
        Mensaje respuesta = sesion.solicitar(
                AccionPermitida.AUDITAR_BITACORA, new Mensaje());
        try {
            String resumen = "Registros revisados: "
                    + respuesta.texto("registrosRevisados");
            if ("SI".equals(respuesta.texto("integra"))) {
                return "Cadena SHA-256 íntegra. " + resumen;
            }
            return respuesta.texto("alerta") + "\n" + resumen + "\n"
                    + respuesta.texto("motivo");
        } finally {
            respuesta.limpiar();
        }
    }

    private static String normalizarMonto(String monto) {
        if (!monto.matches("[0-9]{1,8}(\\.[0-9]{1,2})?")) {
            throw new ExcepcionValidacion("Escribe un monto con hasta 2 decimales.");
        }
        BigDecimal valor = new BigDecimal(monto);
        if (valor.signum() <= 0 || valor.compareTo(MONTO_MAXIMO) > 0) {
            throw new ExcepcionValidacion("El monto debe ser mayor a 0 y hasta 10,000,000.");
        }
        return valor.setScale(2).toPlainString();
    }

    private static byte[] leerDocumento(Path ruta) throws IOException {
        byte[] datos = new byte[MAXIMO_DOCUMENTO + 1];
        int total = 0;
        try (InputStream archivo = Files.newInputStream(ruta)) {
            while (total < datos.length) {
                int leidos = archivo.read(datos, total, datos.length - total);
                if (leidos < 0) {
                    break;
                }
                total += leidos;
            }
            if (total == 0 || total > MAXIMO_DOCUMENTO) {
                throw new ExcepcionValidacion(
                        "El respaldo debe medir entre 1 byte y 512 KB.");
            }
            return Arrays.copyOf(datos, total);
        } finally {
            Arrays.fill(datos, (byte) 0);
        }
    }

    private static boolean verificarFirma(Mensaje orden, byte[] firma)
            throws GeneralSecurityException {
        byte[] documento = orden.bytes("documento");
        try {
            String hash = Cripto.sha256Hex(documento);
            if (!hash.equals(orden.texto("hashDocumento"))) {
                return false;
            }
            byte[] llave = Cripto.desdeB64(
                    orden.texto("llavePublicaSolicitante"));
            Signature verificador = Signature.getInstance("SHA256withRSA");
            KeyFactory fabrica = KeyFactory.getInstance("RSA");
            verificador.initVerify(
                    fabrica.generatePublic(new X509EncodedKeySpec(llave)));
            verificador.update(datosOrden(orden.texto("solicitante"),
                    normalizarMonto(orden.texto("monto")),
                    orden.texto("beneficiario"), orden.texto("descripcion"),
                    hash, orden.texto("marcaTiempo")));
            return verificador.verify(firma);
        } finally {
            Arrays.fill(documento, (byte) 0);
        }
    }

    private static byte[] datosOrden(String usuario, String monto,
                                     String beneficiario, String descripcion,
                                     String hash, String marca) {
        return Cripto.utf8(String.join("|", "SV-ORDEN", "v1", usuario, monto,
                beneficiario, descripcion, hash, marca));
    }

    private static String campos(Mensaje mensaje, String prefijo,
                                 String... etiquetasYCampos) {
        StringBuilder salida = new StringBuilder();
        for (int i = 0; i < etiquetasYCampos.length; i += 2) {
            salida.append(etiquetasYCampos[i]).append(": ")
                    .append(mensaje.texto(prefijo + etiquetasYCampos[i + 1]))
                    .append('\n');
        }
        return salida.toString();
    }

    public static final class Fila {
        private final String id;
        private final String titulo;
        private final String detalle;

        private Fila(String id, String titulo, String detalle) {
            this.id = id;
            this.titulo = titulo;
            this.detalle = detalle;
        }

        public String getId() {
            return id;
        }

        public String getDetalle() {
            return detalle;
        }

        @Override
        public String toString() {
            return titulo;
        }
    }

    public static final class OrdenRevisada {
        private final String id;
        private final String detalle;
        private final boolean decidible;
        private final String huellaFirma;

        private OrdenRevisada(String id, String detalle, boolean decidible,
                               String huellaFirma) {
            this.id = id;
            this.detalle = detalle;
            this.decidible = decidible;
            this.huellaFirma = huellaFirma;
        }

        public String getDetalle() {
            return detalle;
        }

        public boolean puedeDecidir() {
            return decidible;
        }
    }
}
