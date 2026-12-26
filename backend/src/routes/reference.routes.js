import { Router } from 'express';
import { requireAuth } from '../middleware/auth.middleware.js';
import { listReferenceExamples } from '../services/reference.service.js';

const router = Router();

router.get('/', requireAuth, (req, res) => {
  const { search = '', riskLevel = '', pattern = '', page = '1', pageSize = '20' } = req.query;
  const result = listReferenceExamples({
    search: String(search),
    riskLevel: String(riskLevel),
    pattern: String(pattern),
    page: Number(page) || 1,
    pageSize: Number(pageSize) || 20,
  });
  res.json(result);
});

export default router;
