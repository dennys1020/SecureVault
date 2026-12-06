package securevault.core.datos;

import java.math.BigDecimal;

/** Fila de ordenes tal como está en MySQL (campos sensibles todavía cifrados). */
public final class OrdenAlmacenada {

    private final long id;
    private final long idSolicitante;
    private final String solicitante;
    private final String llaveSolicitante;
    private final BigDecimal monto;
    private final String beneficiarioCifrado;
    private final String descripcionCifrada;
    private final String documentoCifrado;
    private final String hashDocumento;
    private final long marcaTiempo;
    private final String firmaSolicitante;
    private final String estado;
    private final String autorizador;
    private final String fechaCreacion;
    private final String fechaDecision;

    OrdenAlmacenada(long id, long idSolicitante, String solicitante, String llaveSolicitante, BigDecimal monto,
                    String beneficiarioCifrado, String descripcionCifrada, String documentoCifrado,
                    String hashDocumento, long marcaTiempo, String firmaSolicitante, String estado,
                    String autorizador, String fechaCreacion, String fechaDecision) {
        this.id = id;
        this.idSolicitante = idSolicitante;
        this.solicitante = solicitante;
        this.llaveSolicitante = llaveSolicitante;
        this.monto = monto;
        this.beneficiarioCifrado = beneficiarioCifrado;
        this.descripcionCifrada = descripcionCifrada;
        this.documentoCifrado = documentoCifrado;
        this.hashDocumento = hashDocumento;
        this.marcaTiempo = marcaTiempo;
        this.firmaSolicitante = firmaSolicitante;
        this.estado = estado;
        this.autorizador = autorizador;
        this.fechaCreacion = fechaCreacion;
        this.fechaDecision = fechaDecision;
    }

    public long id() { return id; }
    public long idSolicitante() { return idSolicitante; }
    public String solicitante() { return solicitante; }
    public String llaveSolicitante() { return llaveSolicitante; }
    public BigDecimal monto() { return monto; }
    public String beneficiarioCifrado() { return beneficiarioCifrado; }
    public String descripcionCifrada() { return descripcionCifrada; }
    /** null en los listados (el documento solo se carga al consultar una orden). */
    public String documentoCifrado() { return documentoCifrado; }
    public String hashDocumento() { return hashDocumento; }
    public long marcaTiempo() { return marcaTiempo; }
    public String firmaSolicitante() { return firmaSolicitante; }
    public String estado() { return estado; }
    public String autorizador() { return autorizador; }
    public String fechaCreacion() { return fechaCreacion; }
    public String fechaDecision() { return fechaDecision; }
}
