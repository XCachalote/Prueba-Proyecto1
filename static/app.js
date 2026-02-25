let token = null;
let auditId = null;

async function api(path, options = {}) {
  const headers = options.headers || {};
  if (token) headers.Authorization = `Bearer ${token}`;
  headers['Content-Type'] = 'application/json';
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    throw new Error(err.error || `HTTP ${response.status}`);
  }
  if (response.headers.get('content-type')?.includes('application/pdf')) {
    return response.blob();
  }
  return response.json();
}

async function login() {
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const data = await api('/api/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
  token = data.token;
  alert(`Sesión iniciada: ${data.full_name}`);
}

async function createAuditFlow() {
  const legal_name = document.getElementById('companyName').value;
  const tax_id = document.getElementById('taxId').value;
  const company = await api('/api/companies', {
    method: 'POST',
    body: JSON.stringify({
      legal_name,
      tax_id,
      full_address: 'Calle Demo 123, Madrid',
      contact_person: 'Contacto Demo',
    }),
  });

  const audit = await api('/api/audits', {
    method: 'POST',
    body: JSON.stringify({
      company_id: company.id,
      audit_date: new Date().toISOString().slice(0, 10),
      scope: 'Infraestructura de red, software y hardware corporativo.',
      remote_access_consent_text: 'La empresa autoriza acceso remoto estrictamente para tareas de auditoría técnica definidas en el alcance.',
      remote_access_consent_signed: true,
      limitation_of_liability: 'El auditor no asume responsabilidad por daños indirectos o pérdida de beneficios derivados de decisiones operativas posteriores al informe.',
      auditor_signature: 'Firma digital auditor demo',
      company_representative_signature: 'Firma digital representante demo',
    }),
  });

  auditId = audit.id;
  await refreshDashboard();
  alert(`Auditoría creada: ${auditId}`);
}

async function addFinding() {
  if (!auditId) return alert('Primero crea la auditoría base.');
  await api('/api/findings', {
    method: 'POST',
    body: JSON.stringify({
      audit_id: auditId,
      category: document.getElementById('category').value,
      control_name: document.getElementById('controlName').value,
      score: Number(document.getElementById('score').value),
      criticality_weight: Number(document.getElementById('weight').value),
    }),
  });
  await refreshDashboard();
}

async function refreshDashboard() {
  if (!auditId) return;
  const data = await api(`/api/dashboard/${auditId}`);
  document.getElementById('aggregateScore').textContent = `Puntuación agregada: ${data.aggregate_score}`;
  const light = document.getElementById('riskLight');
  light.textContent = `Semáforo: ${data.risk_level}`;
  light.className = `light ${data.risk_level}`;

  const cat = document.getElementById('categories');
  cat.innerHTML = '';
  Object.entries(data.categories).forEach(([k, v]) => {
    const li = document.createElement('li');
    li.textContent = `${k}: ${v === null ? '-' : v}`;
    cat.appendChild(li);
  });
}

async function downloadPdf() {
  if (!auditId) return alert('No hay auditoría activa.');
  const blob = await api(`/api/report/${auditId}.pdf`);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `audit_${auditId}.pdf`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
