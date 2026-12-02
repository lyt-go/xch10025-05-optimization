import { computed, onMounted, ref, watch } from 'vue'

import {
  createEntry,
  downloadEntries,
  listEntries,
  moduleMeta,
  runAction as applyAction,
} from '@/api/backend-service'
import type { EntryRow } from '@/data/types'

export const availableRoles = ['张凤龙', '李雪茹', '陈小东', '王国栋', '刘洋', '扎西']

export const roleModules: Record<string, string[]> = {
  '张凤龙': ['species_register', 'tracking_device', 'location_record', 'migration_track', 'rescue_record', 'population_census', 'habitat_survey', 'annual_summary', 'data_analysis', 'equipment_mgmt', 'genetic_sample', 'public_education', 'cooperation_project', 'photo_archive', 'research_output'],
  '李雪茹': ['species_register', 'tracking_device', 'behavior_observe', 'population_census', 'habitat_survey', 'patrol_record', 'threat_assessment', 'genetic_sample', 'public_education', 'cooperation_project', 'research_output'],
  '陈小东': ['species_register', 'habitat_survey', 'population_census', 'patrol_record', 'threat_assessment', 'public_education', 'data_analysis', 'research_output'],
  '王国栋': ['species_register', 'tracking_device', 'migration_track', 'behavior_observe', 'habitat_survey', 'population_census', 'patrol_record', 'threat_assessment', 'public_education', 'photo_archive', 'research_output', 'cooperation_project', 'annual_summary'],
}

const linkMap: Record<string, { module: string; label: string }[]> = {
  species_register: [
    { module: 'tracking_device', label: '追踪设备' },
    { module: 'location_record', label: '位置记录' },
    { module: 'migration_track', label: '迁徙路线' },
    { module: 'annual_summary', label: '年度总结' },
  ],
  tracking_device: [
    { module: 'species_register', label: '物种登记' },
    { module: 'location_record', label: '位置记录' },
    { module: 'migration_track', label: '迁徙路线' },
  ],
  location_record: [
    { module: 'tracking_device', label: '追踪设备' },
    { module: 'migration_track', label: '迁徙路线' },
    { module: 'data_analysis', label: '数据分析' },
  ],
  migration_track: [
    { module: 'location_record', label: '位置记录' },
    { module: 'annual_summary', label: '年度总结' },
    { module: 'data_analysis', label: '数据分析' },
  ],
  rescue_record: [
    { module: 'genetic_sample', label: '遗传样本' },
    { module: 'population_census', label: '种群普查' },
  ],
  genetic_sample: [
    { module: 'rescue_record', label: '救护记录' },
    { module: 'population_census', label: '种群普查' },
    { module: 'data_analysis', label: '数据分析' },
  ],
  patrol_record: [
    { module: 'threat_assessment', label: '威胁评估' },
    { module: 'public_education', label: '公众宣教' },
  ],
  threat_assessment: [
    { module: 'patrol_record', label: '巡护记录' },
    { module: 'public_education', label: '公众宣教' },
  ],
  habitat_survey: [
    { module: 'population_census', label: '种群普查' },
    { module: 'data_analysis', label: '数据分析' },
  ],
  population_census: [
    { module: 'habitat_survey', label: '栖息地调查' },
    { module: 'data_analysis', label: '数据分析' },
    { module: 'annual_summary', label: '年度总结' },
  ],
  photo_archive: [
    { module: 'research_output', label: '研究成果' },
  ],
  research_output: [
    { module: 'photo_archive', label: '影像档案' },
    { module: 'annual_summary', label: '年度总结' },
    { module: 'cooperation_project', label: '合作项目' },
  ],
  cooperation_project: [
    { module: 'research_output', label: '研究成果' },
    { module: 'annual_summary', label: '年度总结' },
  ],
  data_analysis: [
    { module: 'behavior_observe', label: '行为观测' },
    { module: 'population_census', label: '种群普查' },
    { module: 'habitat_survey', label: '栖息地调查' },
  ],
  annual_summary: [
    { module: 'migration_track', label: '迁徙路线' },
    { module: 'population_census', label: '种群普查' },
    { module: 'research_output', label: '研究成果' },
  ],
}

const crossValidateFields: Record<string, { module: string; field: string }> = {
  '追踪设备.佩戴对象': { module: 'species_register', field: '物种名称' },
  '位置记录.设备编号': { module: 'tracking_device', field: '设备编号' },
  '遗传样本.来源个体': { module: 'rescue_record', field: '救护对象' },
  '种群普查.普查区域': { module: 'habitat_survey', field: '调查区域' },
  '种群普查.目标物种': { module: 'species_register', field: '物种名称' },
}

export function useWorkbench(moduleKey: () => string) {
  const meta = computed(() => moduleMeta(moduleKey()))
  const rows = ref<EntryRow[]>([])
  const total = ref(0)
  const errorMessage = ref('')
  const noticeMessage = ref('')
  const filters = ref<Record<string, string>>({})
  const filterFields = computed(() => meta.value.fields.slice(0, 3))
  const showCreate = ref(false)
  const creating = ref(false)
  const createValues = ref<Record<string, string>>({})
  const createWarnings = ref<Record<string, string>>({})
  const expandedRow = ref<EntryRow | null>(null)
  const currentRole = ref('')

  const canCreate = computed(() => {
    if (!currentRole.value) return true
    return (roleModules[currentRole.value] || []).includes(moduleKey())
  })

  const crossRefs = computed(() => linkMap[moduleKey()] || [])

  const stats = computed(() => [
    { label: meta.value.metrics[0], value: total.value },
    { label: meta.value.metrics[1], value: rows.value.filter((row) => row.status === meta.value.statuses[1]).length },
    {
      label: meta.value.metrics[2],
      value: rows.value.filter((row) => row.status === meta.value.statuses[0]).length,
    },
  ])

  const statusSummary = computed(() =>
    meta.value.statuses.map((status) => ({
      status,
      count: rows.value.filter((row) => String(row.status) === status).length,
    })),
  )

  function getRowRefs(row: EntryRow): { module: string; id: number; status: string }[] {
    const refs: { module: string; id: number; status: string }[] = []
    const crossMap = crossRefs.value
    if (!crossMap.length) return refs
    for (const link of crossMap) {
      const val = String(row[meta.value.fields[0]] ?? '')
      const matching = rows.value.filter((r) =>
        Object.values(r).some((v) => String(v).includes(val))
      )
      if (matching.length && matching[0].id !== row.id) {
        refs.push({
          module: link.label,
          id: Number(matching[0].id),
          status: String(matching[0].status),
        })
      }
    }
    return refs
  }

  function toggleRowRefs(row: EntryRow) {
    expandedRow.value = expandedRow.value?.id === row.id ? null : row
  }

  function getAvailableActions(row: EntryRow): string[] {
    const current = String(row.status)
    const allActions = meta.value.actions
    const targets = meta.value.actionTargets
    const currentIndex = meta.value.statuses.indexOf(current)
    if (currentIndex < 0) return allActions
    return allActions.filter((action) => {
      const target = targets[action]
      if (!target) return false
      const targetIndex = meta.value.statuses.indexOf(target)
      return targetIndex > currentIndex || action.includes('退回') || action.includes('重查') || action.includes('更新') || action.includes('补拍')
    })
  }

  function isWarnAction(action: string): boolean {
    return action.includes('退回') || action.includes('报修') || action.includes('重查')
  }

  function isActionDisabled(action: string, _row: EntryRow): boolean {
    const role = currentRole.value
    if (role && !(roleModules[role] || []).includes(moduleKey())) return true
    return false
  }

  function onFieldChange(field: string) {
    createWarnings.value[field] = ''
    const key = `${meta.value.name}.${field}`
    const ref = crossValidateFields[key]
    if (!ref) return
    createWarnings.value[field] = `关联模块：${ref.module}(${ref.field})`
  }

  let requestNumber = 0

  async function reload() {
    const current = ++requestNumber
    errorMessage.value = ''
    noticeMessage.value = ''
    try {
      const payload = await listEntries(meta.value.key, filters.value)
      if (current !== requestNumber) return
      rows.value = payload.items
      total.value = payload.total
    } catch (error) {
      if (current === requestNumber) errorMessage.value = error instanceof Error ? error.message : '业务列表读取失败'
    }
  }

  function resetFilters() {
    filters.value = {}
    void reload()
  }

  async function exportRows() {
    errorMessage.value = ''
    try {
      await downloadEntries(meta.value.key, filters.value)
    } catch (error) {
      errorMessage.value = error instanceof Error ? error.message : '导出失败'
    }
  }

  function openCreate() {
    if (!canCreate.value) {
      errorMessage.value = `当前角色「${currentRole.value}」无权登记${meta.value.name}数据`
      return
    }
    createValues.value = Object.fromEntries(meta.value.fields.map((field) => [field, '']))
    createWarnings.value = {}
    errorMessage.value = ''
    showCreate.value = true
  }

  async function submitCreate() {
    creating.value = true
    errorMessage.value = ''
    try {
      const result = await createEntry(meta.value.key, createValues.value)
      if (!result.ok) throw new Error(result.message)
      showCreate.value = false
      await reload()
    } catch (error) {
      errorMessage.value = error instanceof Error ? error.message : '登记失败'
    } finally {
      creating.value = false
    }
  }

  async function runAction(action: string, row: EntryRow) {
    errorMessage.value = ''
    noticeMessage.value = ''
    let remark: string | undefined
    if (action.includes('补拍')) {
      const input = window.prompt('请输入原巡护记录编号（本条将改列为该记录的补拍，同一巡护事件合计只算一起）')
      if (input === null) return
      remark = input.trim()
    }
    try {
      const result = await applyAction(meta.value.key, Number(row.id), action, remark)
      if (!result.ok) throw new Error(result.message)
      await reload()
      noticeMessage.value = result.message
    } catch (error) {
      errorMessage.value = error instanceof Error ? error.message : '操作失败'
    }
  }

  onMounted(reload)
  watch(moduleKey, reload)

  return {
    meta,
    rows,
    total,
    errorMessage,
    noticeMessage,
    filters,
    filterFields,
    showCreate,
    creating,
    createValues,
    createWarnings,
    expandedRow,
    currentRole,
    canCreate,
    crossRefs,
    stats,
    statusSummary,
    getRowRefs,
    toggleRowRefs,
    getAvailableActions,
    isWarnAction,
    isActionDisabled,
    onFieldChange,
    resetFilters,
    exportRows,
    openCreate,
    submitCreate,
    runAction,
    reload,
  }
}