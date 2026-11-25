/**
 * Sigma Threat Detection Rule Compiler
 * Compiles open-source Sigma YAML/JSON detection rules into Lucene, Elasticsearch Query DSL, and Splunk SPL queries.
 */

export class SigmaRuleCompiler {
  /**
   * @param {Object} [options]
   * @param {string} [options.defaultTarget='lucene'] - Target backend: 'lucene', 'splunk', 'elasticsearch'
   */
  constructor(options = {}) {
    this.defaultTarget = options.defaultTarget || 'lucene';
  }

  /**
   * Compile a parsed Sigma rule specification into target SIEM queries
   * @param {Object} rule - Sigma rule JSON
   * @param {string} [target] - 'lucene', 'splunk', or 'elasticsearch'
   * @returns {Object} Compiled query, metadata, and MITRE ATT&CK tags
   */
  compile(rule, target = this.defaultTarget) {
    if (!rule || !rule.detection || !rule.detection.condition) {
      throw new Error('Invalid Sigma rule: detection section with condition is required');
    }

    const { detection, title, level, tags = [] } = rule;
    const mitreTags = tags.filter(t => t.toLowerCase().startsWith('attack.'));

    let compiledQuery = '';

    switch (target.toLowerCase()) {
      case 'splunk':
        compiledQuery = this._compileToSplunk(detection);
        break;
      case 'elasticsearch':
      case 'es':
        compiledQuery = this._compileToElasticsearch(detection);
        break;
      case 'lucene':
      default:
        compiledQuery = this._compileToLucene(detection);
        break;
    }

    return {
      ruleTitle: title || 'Unnamed Sigma Rule',
      severity: (level || 'medium').toUpperCase(),
      targetPlatform: target,
      mitreAttackTechniques: mitreTags,
      query: compiledQuery,
      compiledAt: new Date().toISOString()
    };
  }

  _compileToLucene(detection) {
    const condition = detection.condition;
    const clauses = {};

    // Process selection blocks
    for (const [key, filter] of Object.entries(detection)) {
      if (key === 'condition') continue;
      clauses[key] = this._selectionToLucene(filter);
    }

    // Resolve condition
    let finalQuery = condition;
    for (const [key, expr] of Object.entries(clauses)) {
      const regex = new RegExp(`\\b${key}\\b`, 'g');
      finalQuery = finalQuery.replace(regex, `(${expr})`);
    }

    finalQuery = finalQuery.replace(/\band\b/gi, 'AND').replace(/\bor\b/gi, 'OR').replace(/\bnot\b/gi, 'NOT');
    return finalQuery;
  }

  _selectionToLucene(filter) {
    if (!filter || typeof filter !== 'object') return '*:*';
    const subClauses = [];

    for (const [rawField, value] of Object.entries(filter)) {
      const [field, modifier] = rawField.split('|');

      if (Array.isArray(value)) {
        const valueClauses = value.map(val => this._formatLuceneField(field, val, modifier));
        subClauses.push(`(${valueClauses.join(' OR ')})`);
      } else {
        subClauses.push(this._formatLuceneField(field, value, modifier));
      }
    }

    return subClauses.join(' AND ');
  }

  _formatLuceneField(field, value, modifier) {
    if (modifier === 'contains') return `${field}:*${value}*`;
    if (modifier === 'startswith') return `${field}:${value}*`;
    if (modifier === 'endswith') return `${field}:*${value}`;
    if (typeof value === 'string' && value.includes(' ')) return `${field}:"${value}"`;
    return `${field}:${value}`;
  }

  _compileToSplunk(detection) {
    const lucene = this._compileToLucene(detection);
    // Convert field:value to field="value"
    return lucene
      .replace(/(\w+):(\*?[a-zA-Z0-9_\-\.]+\*?)/g, '$1="$2"')
      .replace(/AND/g, '')
      .trim();
  }

  _compileToElasticsearch(detection) {
    const luceneQuery = this._compileToLucene(detection);
    return JSON.stringify({
      query: {
        query_string: {
          query: luceneQuery,
          analyze_wildcard: true
        }
      }
    }, null, 2);
  }
}

export default SigmaRuleCompiler;
if (typeof module !== 'undefined' && module.exports) {
  module.exports = SigmaRuleCompiler;
  module.exports.SigmaRuleCompiler = SigmaRuleCompiler;
}
