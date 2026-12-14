# -*- coding: utf-8 -*-
"""
批量任务路由模块
处理批量查询任务相关的API
"""
import os
import json
from aiohttp import web
from middlewares import jsondump, wj
from mlog import logger
from log_collector import log_collector


routes = web.RouteTableDef()


@jsondump
@routes.view(r"/query/task")
async def querytask(request):
    """查询任务进度"""
    taskname = request.query.get("taskname")
    task = request.app["tasks"].get(taskname)
    if task is not None:
        return wj({
                "code": 200,
                "curpro": task.curpro,
                "numpro": task.numpro,
                "tasktype": task.appname,
                "progress": int(task.curpro / task.numpro * 100),
                "query_keywords": task.query_keywords,  # 返回查询关键词列表
                "data":task.domains
            })
    else:
        return wj({
            "code":404,
            "message":"任务不存在"
        })


@jsondump
@routes.view(r"/create/task")
async def create_task_catch(request):
    """Legacy execution bypasses PostgreSQL budgets; use the workbench task queue."""
    return wj({"code": 403, "message": "请通过信息收集工作台创建任务，以使用出口共享限流"})


@jsondump
@routes.view(r"/delete/task")
async def del_task(request):
    """删除批量查询任务"""
    if request.method == "POST":
        data = await request.json()
        taskname = data.get("task")

        if taskname in request.app["tasks"]:
            # 标记任务为取消状态
            task = request.app["tasks"][taskname]
            task.cancelled = True

            # 从任务管理器中移除
            task_manager = request.app.get('task_manager')
            if task_manager:
                task_manager.remove_task(taskname)

            # 从应用任务字典中删除
            del request.app["tasks"][taskname]

            logger.warning(f"删除批量查询任务：{taskname}")
            log_collector.add_log(f"删除批量查询任务：{taskname}")
            return wj({"code": 200})
        else:
            return wj({"code":404,"message":"任务不存在，可能已经完成或删除"})


@routes.view(r"/batch/tasks")
async def get_batch_tasks(request):
    """获取批量任务列表"""
    try:
        db = request.app.get("db")
        if not db:
            return {"code": 500, "message": "数据库未初始化"}

        limit = int(request.query.get("limit", 20))
        offset = int(request.query.get("offset", 0))
        status = request.query.get("status", "")

        tasks = db.get_batch_tasks(limit=limit, offset=offset, status=status if status else None)
        total = db.get_batch_tasks_count(status=status if status else None)

        return wj({"code": 200, "data": tasks, "total": total})
    except Exception as e:
        logger.error(f"获取批量任务列表失败: {e}")
        return wj({"code": 500, "message": f"获取任务列表失败: {str(e)}"})


@routes.view(r"/batch/task/{task_name}")
async def get_batch_task_detail(request):
    """获取批量任务详情"""
    try:
        task_name = request.match_info.get("task_name")

        db = request.app.get("db")
        if not db:
            return wj({"code": 500, "message": "数据库未初始化"})

        task = db.get_batch_task_detail(task_name)

        if task:
            # 如果任务已完成且有结果文件，读取结果
            if task.get('result_file') and os.path.exists(task['result_file']):
                try:
                    with open(task['result_file'], 'r', encoding='utf-8') as f:
                        result_data = json.load(f)
                        task['result_data'] = result_data
                except Exception as e:
                    logger.error(f"读取结果文件失败: {e}")

            return wj({"code": 200, "data": task})
        else:
            return wj({"code": 404, "message": "任务不存在"})
    except Exception as e:
        logger.error(f"获取批量任务详情失败: {e}")
        return wj({"code": 500, "message": f"获取任务详情失败: {str(e)}"})


@routes.view(r"/batch/task/delete/{task_name}")
async def delete_batch_task_api(request):
    """删除批量任务"""
    try:
        task_name = request.match_info.get("task_name")

        db = request.app.get("db")
        if not db:
            return wj({"code": 500, "message": "数据库未初始化"})

        success = db.delete_batch_task(task_name)

        if success:
            return wj({"code": 200, "message": "删除成功"})
        else:
            return wj({"code": 500, "message": "删除失败"})
    except Exception as e:
        logger.error(f"删除批量任务失败: {e}")
        return wj({"code": 500, "message": f"删除任务失败: {str(e)}"})


def setup_batch_routes(app):
    """注册批量任务路由"""
    app.add_routes(routes)
